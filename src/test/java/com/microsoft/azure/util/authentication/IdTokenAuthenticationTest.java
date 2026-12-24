package com.microsoft.azure.util.authentication;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.credential.TokenRequestContext;
import com.azure.core.http.HttpClient;
import com.azure.core.http.HttpHeaders;
import com.azure.core.http.HttpRequest;
import com.azure.core.http.HttpResponse;
import com.cloudbees.hudson.plugins.folder.Folder;
import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.domains.DomainRequirement;
import com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl;
import com.microsoft.azure.util.AzureCredentials;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.model.ItemGroup;
import hudson.model.User;
import hudson.security.ACL;
import hudson.security.ACLContext;
import hudson.util.FormValidation;
import hudson.util.ListBoxModel;
import hudson.util.Secret;
import io.jenkins.plugins.oidc_provider.IdTokenStringCredentials;
import java.net.URLDecoder;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import jenkins.model.Jenkins;
import net.sf.json.JSONObject;
import org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockAuthorizationStrategy;
import org.jvnet.hudson.test.TestExtension;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.springframework.security.core.Authentication;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

@WithJenkins
class IdTokenAuthenticationTest {

    private static final String TENANT = "11111111-1111-1111-1111-111111111111";
    private static final String CLIENT_ID = "22222222-2222-2222-2222-222222222222";
    private static final String SUBSCRIPTION = "33333333-3333-3333-3333-333333333333";

    @Test
    void assertionReadsTheCurrentSecretEachTime(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("one")));
        IdTokenClientAssertion assertion = new IdTokenClientAssertion("token", null);

        assertEquals("one", assertion.get());

        replaceSystemCredentials(
                "token", new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("two")));
        assertEquals("two", assertion.get());
    }

    @Test
    void missingCredentialGivesClearError(JenkinsRule j) {
        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> new IdTokenClientAssertion("missing", null).get());
        assertThat(e.getMessage(), containsString("'missing' was not found in the global Jenkins credentials"));
    }

    @Test
    void credentialOfTheWrongTypeGivesClearError(JenkinsRule j) throws Exception {
        addSystemCredentials(
                new UsernamePasswordCredentialsImpl(CredentialsScope.SYSTEM, "token", "", "user", "password1234"));

        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> new IdTokenClientAssertion("token", null).get());
        assertThat(e.getMessage(), containsString("'token' is not a Secret text credential"));
    }

    @Test
    void emptyTokenGivesClearError(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("")));

        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> new IdTokenClientAssertion("token", null).get());
        assertThat(e.getMessage(), containsString("'token' supplied an empty token"));
    }

    @Test
    void sendsTheIdTokenAsTheClientAssertion(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("one")));
        FakeEntra entra = new FakeEntra();
        TokenCredential credential = new IdTokenClientAssertion("token", null)
                .buildTokenCredential(CLIENT_ID, TENANT, "https://login.microsoftonline.com/", entra);

        AccessToken token = credential
                .getToken(new TokenRequestContext().addScopes("https://management.azure.com/.default"))
                .block(Duration.ofSeconds(30));
        assertNotNull(token);
        assertEquals("access-token", token.getToken());

        replaceSystemCredentials(
                "token", new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("two")));
        credential
                .getToken(new TokenRequestContext().addScopes("https://vault.azure.net/.default"))
                .block(Duration.ofSeconds(30));

        assertEquals(2, entra.tokenRequests.size());
        for (int i = 0; i < 2; i++) {
            Map<String, String> form = entra.tokenRequests.get(i);
            assertEquals("https://login.microsoftonline.com/" + TENANT + "/oauth2/v2.0/token", form.get("url"));
            assertEquals(CLIENT_ID, form.get("client_id"));
            assertEquals("client_credentials", form.get("grant_type"));
            assertEquals("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", form.get("client_assertion_type"));
        }
        assertEquals("one", entra.tokenRequests.get(0).get("client_assertion"));
        assertEquals("two", entra.tokenRequests.get(1).get("client_assertion"));
    }

    @Test
    void aReplacedIdTokenWithANarrowerScopeIsRefusedToExistingClients(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.GLOBAL, "token", "", Secret.fromString("one")));
        AzureCredentials azureCredentials =
                new AzureCredentials(CredentialsScope.GLOBAL, "sp", "", SUBSCRIPTION, CLIENT_ID);
        azureCredentials.setTenant(TENANT);
        azureCredentials.setAuthentication(new IdTokenAuthentication("token"));
        addSystemCredentials(azureCredentials);
        FakeEntra entra = new FakeEntra();
        IdTokenClientAssertion assertion = new IdTokenClientAssertion("token", azureCredentials);
        TokenCredential credential =
                assertion.buildTokenCredential(CLIENT_ID, TENANT, "https://login.microsoftonline.com/", entra);
        credential
                .getToken(new TokenRequestContext().addScopes("https://management.azure.com/.default"))
                .block(Duration.ofSeconds(30));

        replaceSystemCredentials(
                "token", new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("two")));

        IllegalStateException e = assertThrows(IllegalStateException.class, assertion::get);
        assertThat(e.getMessage(), containsString("'token' has the System scope"));
        RuntimeException fromClient = assertThrows(
                RuntimeException.class,
                () -> credential
                        .getToken(new TokenRequestContext().addScopes("https://vault.azure.net/.default"))
                        .block(Duration.ofSeconds(30)));
        assertThat(messages(fromClient), containsString("'token' has the System scope"));
        assertEquals(1, entra.tokenRequests.size());
        assertEquals("one", entra.tokenRequests.get(0).get("client_assertion"));
    }

    @Test
    void worksWithAnOpenIdConnectIdToken(JenkinsRule j) throws Exception {
        IdTokenStringCredentials idToken = new IdTokenStringCredentials(CredentialsScope.SYSTEM, "oidc", "");
        idToken.setAudience("api://AzureADTokenExchange");
        addSystemCredentials(idToken);

        String jwt = new IdTokenClientAssertion("oidc", null).get();

        String[] parts = jwt.split("\\.");
        assertEquals(3, parts.length);
        JSONObject claims =
                JSONObject.fromObject(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
        String rootUrl = j.jenkins.getRootUrl();
        assertEquals(rootUrl + "oidc", claims.getString("iss"));
        // jjwt writes the audience as an array with a single value
        assertEquals(
                "[\"api://AzureADTokenExchange\"]", claims.getJSONArray("aud").toString());
        // Outside builds the global claim templates apply: by default the subject is the Jenkins URL
        assertEquals(rootUrl, claims.getString("sub"));
    }

    @Test
    void otherCredentialsProvidersAreNotAsked(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("jwt")));
        OtherProvider other =
                j.jenkins.getExtensionList(CredentialsProvider.class).get(OtherProvider.class);
        IdTokenAuthentication.DescriptorImpl descriptor =
                j.jenkins.getDescriptorByType(IdTokenAuthentication.DescriptorImpl.class);

        assertEquals("jwt", new IdTokenClientAssertion("token", null).get());
        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> new IdTokenClientAssertion("elsewhere", null).get());
        assertThat(e.getMessage(), containsString("'elsewhere' was not found"));
        List<String> offered = optionValues(descriptor.doFillCredentialsIdItems(null, ""));
        assertThat(offered, hasItem("token"));
        assertThat(offered, not(hasItem("elsewhere")));
        assertEquals(0, other.lookups.get());
    }

    @Test
    void theFormOnlyOffersAnIdTokenToCredentialsAtTheJenkinsRoot(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("jwt")));
        Folder folder = j.jenkins.createProject(Folder.class, "folder");
        IdTokenAuthentication.DescriptorImpl descriptor =
                j.jenkins.getDescriptorByType(IdTokenAuthentication.DescriptorImpl.class);

        FormValidation verify = descriptor.doVerifyConfiguration(
                folder, SUBSCRIPTION, CLIENT_ID, TENANT, "Azure", "", "", "", "", "token", "");
        assertEquals(FormValidation.Kind.ERROR, verify.kind);
        assertThat(verify.getMessage(), containsString("only be used by an Azure Service Principal"));
        assertEquals(FormValidation.Kind.ERROR, descriptor.doCheckCredentialsId(folder, "token", "").kind);
        assertEquals(FormValidation.Kind.OK, descriptor.doCheckCredentialsId(null, "token", "SYSTEM").kind);
        assertThat(optionValues(descriptor.doFillCredentialsIdItems(folder, "")), not(hasItem("token")));
        assertThat(optionValues(descriptor.doFillCredentialsIdItems(null, "")), hasItem("token"));
    }

    @Test
    void theFormOnlyListsIdTokensToUsersWhoMayViewCredentials(JenkinsRule j) throws Exception {
        addSystemCredentials(
                new StringCredentialsImpl(CredentialsScope.SYSTEM, "github-token", "", Secret.fromString("ghp")));
        j.jenkins.setSecurityRealm(j.createDummySecurityRealm());
        j.jenkins.setAuthorizationStrategy(new MockAuthorizationStrategy()
                .grant(Jenkins.READ, CredentialsProvider.CREATE)
                .everywhere()
                .to("creator")
                .grant(Jenkins.READ, CredentialsProvider.CREATE, CredentialsProvider.VIEW)
                .everywhere()
                .to("viewer"));
        IdTokenAuthentication.DescriptorImpl descriptor =
                j.jenkins.getDescriptorByType(IdTokenAuthentication.DescriptorImpl.class);

        try (ACLContext ignored = ACL.as2(User.getById("creator", true).impersonate2())) {
            assertEquals(List.of(""), optionValues(descriptor.doFillCredentialsIdItems(null, "")));
            assertEquals(FormValidation.Kind.OK, descriptor.doCheckCredentialsId(null, "github-token", "GLOBAL").kind);
        }
        try (ACLContext ignored = ACL.as2(User.getById("viewer", true).impersonate2())) {
            assertEquals(List.of("", "github-token"), optionValues(descriptor.doFillCredentialsIdItems(null, "")));
            assertEquals(
                    FormValidation.Kind.ERROR, descriptor.doCheckCredentialsId(null, "github-token", "GLOBAL").kind);
        }
    }

    @Test
    void theFormListsTheSelectedIdTokenUnderItsOwnName(JenkinsRule j) throws Exception {
        addSystemCredentials(
                new StringCredentialsImpl(CredentialsScope.GLOBAL, "token", "The ID token", Secret.fromString("jwt")));
        IdTokenAuthentication.DescriptorImpl descriptor =
                j.jenkins.getDescriptorByType(IdTokenAuthentication.DescriptorImpl.class);

        ListBoxModel items = descriptor.doFillCredentialsIdItems(null, "token");
        assertEquals(
                List.of("The ID token"),
                items.stream()
                        .filter(option -> "token".equals(option.value))
                        .map(option -> option.name)
                        .collect(Collectors.toList()));
    }

    @Test
    void verifyReportsAMissingIdTokenCredential(JenkinsRule j) {
        IdTokenAuthentication.DescriptorImpl descriptor =
                j.jenkins.getDescriptorByType(IdTokenAuthentication.DescriptorImpl.class);
        FormValidation verify = descriptor.doVerifyConfiguration(
                null, SUBSCRIPTION, CLIENT_ID, TENANT, "Azure", "", "", "", "", "missing", "GLOBAL");
        assertEquals(FormValidation.Kind.ERROR, verify.kind);
        assertThat(verify.getMessage(), containsString("was not found"));
    }

    @Test
    void verifyReportsThatNoIdTokenIsSelected(JenkinsRule j) {
        IdTokenAuthentication.DescriptorImpl descriptor =
                j.jenkins.getDescriptorByType(IdTokenAuthentication.DescriptorImpl.class);
        FormValidation verify = descriptor.doVerifyConfiguration(
                null, SUBSCRIPTION, CLIENT_ID, TENANT, "Azure", "", "", "", "", "", "");
        assertEquals(FormValidation.Kind.ERROR, verify.kind);
        assertThat(verify.getMessage(), containsString("The ID token (federated credential) is missing"));
    }

    @Test
    void theFormRefusesASystemIdTokenForGlobalCredentials(JenkinsRule j) throws Exception {
        addSystemCredentials(
                new StringCredentialsImpl(CredentialsScope.SYSTEM, "system", "", Secret.fromString("jwt")));
        addSystemCredentials(
                new StringCredentialsImpl(CredentialsScope.GLOBAL, "global", "", Secret.fromString("jwt")));
        IdTokenAuthentication.DescriptorImpl descriptor =
                j.jenkins.getDescriptorByType(IdTokenAuthentication.DescriptorImpl.class);

        FormValidation check = descriptor.doCheckCredentialsId(null, "system", "GLOBAL");
        assertEquals(FormValidation.Kind.ERROR, check.kind);
        assertThat(check.getMessage(), containsString("has the System scope"));
        FormValidation verify = descriptor.doVerifyConfiguration(
                null, SUBSCRIPTION, CLIENT_ID, TENANT, "Azure", "", "", "", "", "system", "GLOBAL");
        assertEquals(FormValidation.Kind.ERROR, verify.kind);
        assertThat(verify.getMessage(), containsString("has the System scope"));

        assertEquals(FormValidation.Kind.OK, descriptor.doCheckCredentialsId(null, "global", "GLOBAL").kind);
        assertEquals(FormValidation.Kind.OK, descriptor.doCheckCredentialsId(null, "system", "SYSTEM").kind);
        assertEquals(FormValidation.Kind.OK, descriptor.doCheckCredentialsId(null, "global", "SYSTEM").kind);
    }

    /**
     * A credentials provider other than the global Jenkins credentials, such as the Azure Key Vault plugin's.
     */
    @TestExtension("otherCredentialsProvidersAreNotAsked")
    public static class OtherProvider extends CredentialsProvider {
        private final AtomicInteger lookups = new AtomicInteger();

        @NonNull
        @Override
        public <C extends Credentials> List<C> getCredentialsInItemGroup(
                @NonNull Class<C> type,
                ItemGroup itemGroup,
                Authentication authentication,
                @NonNull List<DomainRequirement> domainRequirements) {
            lookups.incrementAndGet();
            StringCredentialsImpl elsewhere =
                    new StringCredentialsImpl(CredentialsScope.GLOBAL, "elsewhere", "", Secret.fromString("jwt"));
            return type.isInstance(elsewhere) ? List.of(type.cast(elsewhere)) : List.of();
        }
    }

    private static String messages(Throwable e) {
        StringBuilder messages = new StringBuilder();
        for (Throwable t = e; t != null; t = t.getCause()) {
            messages.append(t.getMessage()).append('\n');
        }
        return messages.toString();
    }

    private static List<String> optionValues(ListBoxModel model) {
        return model.stream().map(option -> option.value).collect(Collectors.toList());
    }

    private static void addSystemCredentials(Credentials credentials) throws Exception {
        SystemCredentialsProvider.getInstance().getCredentials().add(credentials);
        SystemCredentialsProvider.getInstance().save();
    }

    private static void replaceSystemCredentials(String id, Credentials credentials) throws Exception {
        List<Credentials> all = SystemCredentialsProvider.getInstance().getCredentials();
        all.removeIf(c -> c instanceof com.cloudbees.plugins.credentials.common.IdCredentials ic
                && ic.getId().equals(id));
        addSystemCredentials(credentials);
    }

    /**
     * Answers MSAL's instance discovery and token requests like Entra ID would, and records the token requests.
     */
    private static final class FakeEntra implements HttpClient {
        private final List<Map<String, String>> tokenRequests = new ArrayList<>();

        @Override
        public Mono<HttpResponse> send(HttpRequest request) {
            String url = request.getUrl().toString();
            if (url.contains("/discovery/instance")) {
                return Mono.just(new JsonResponse(request, """
                        {"tenant_discovery_endpoint":\
                        "https://login.microsoftonline.com/%s/v2.0/.well-known/openid-configuration",\
                        "api-version":"1.1","metadata":[{"preferred_network":"login.microsoftonline.com",\
                        "preferred_cache":"login.windows.net","aliases":["login.microsoftonline.com",\
                        "login.windows.net","login.microsoft.com","sts.windows.net"]}]}""".formatted(TENANT)));
            }
            if (url.endsWith("/oauth2/v2.0/token")) {
                Map<String, String> form = new HashMap<>();
                form.put("url", url);
                String body = request.getBodyAsBinaryData().toString();
                for (String pair : body.split("&")) {
                    String[] kv = pair.split("=", 2);
                    form.put(
                            URLDecoder.decode(kv[0], StandardCharsets.UTF_8),
                            kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "");
                }
                synchronized (tokenRequests) {
                    tokenRequests.add(form);
                }
                return Mono.just(new JsonResponse(
                        request,
                        "{\"token_type\":\"Bearer\",\"expires_in\":3599,\"ext_expires_in\":3599,"
                                + "\"access_token\":\"access-token\"}"));
            }
            return Mono.error(new IllegalStateException("Unexpected request to " + url));
        }
    }

    private static final class JsonResponse extends HttpResponse {
        private final byte[] body;
        private final HttpHeaders headers = new HttpHeaders().set("Content-Type", "application/json");

        JsonResponse(HttpRequest request, String body) {
            super(request);
            this.body = body.getBytes(StandardCharsets.UTF_8);
        }

        @Override
        public int getStatusCode() {
            return 200;
        }

        @Override
        public String getHeaderValue(String name) {
            return headers.getValue(name);
        }

        @Override
        public HttpHeaders getHeaders() {
            return headers;
        }

        @Override
        public Flux<ByteBuffer> getBody() {
            return Flux.just(ByteBuffer.wrap(body));
        }

        @Override
        public Mono<byte[]> getBodyAsByteArray() {
            return Mono.just(body);
        }

        @Override
        public Mono<String> getBodyAsString() {
            return Mono.just(new String(body, StandardCharsets.UTF_8));
        }

        @Override
        public Mono<String> getBodyAsString(Charset charset) {
            return Mono.just(new String(body, charset));
        }
    }
}
