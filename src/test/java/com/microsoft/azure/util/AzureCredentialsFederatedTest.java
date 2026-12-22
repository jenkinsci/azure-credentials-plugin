package com.microsoft.azure.util;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.credential.TokenRequestContext;
import com.azure.core.http.HttpClient;
import com.azure.core.http.HttpHeaders;
import com.azure.core.http.HttpRequest;
import com.azure.core.http.HttpResponse;
import com.azure.identity.ClientAssertionCredential;
import com.cloudbees.hudson.plugins.folder.Folder;
import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.CredentialsStore;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.domains.Domain;
import com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl;
import com.microsoft.jenkins.credentials.AzureResourceManagerCache;
import hudson.model.FreeStyleProject;
import hudson.util.FormValidation;
import hudson.util.ListBoxModel;
import hudson.util.Secret;
import io.jenkins.plugins.casc.ConfigurationAsCode;
import io.jenkins.plugins.casc.ConfigurationContext;
import io.jenkins.plugins.casc.Configurator;
import io.jenkins.plugins.casc.ConfiguratorRegistry;
import io.jenkins.plugins.casc.misc.Util;
import io.jenkins.plugins.casc.model.CNode;
import io.jenkins.plugins.casc.yaml.YamlSource;
import io.jenkins.plugins.oidc_provider.IdTokenStringCredentials;
import java.io.ByteArrayInputStream;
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
import java.util.stream.Collectors;
import net.sf.json.JSONObject;
import org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

@WithJenkins
class AzureCredentialsFederatedTest {

    private static final String TENANT = "11111111-1111-1111-1111-111111111111";
    private static final String CLIENT_ID = "22222222-2222-2222-2222-222222222222";
    private static final String SUBSCRIPTION = "33333333-3333-3333-3333-333333333333";

    @Test
    void assertionReadsTheCurrentSecretEachTime(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("one")));
        IdTokenClientAssertion assertion = new IdTokenClientAssertion("token");

        assertEquals("one", assertion.get());

        replaceSystemCredentials(
                "token", new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("two")));
        assertEquals("two", assertion.get());
    }

    @Test
    void missingCredentialGivesClearError(JenkinsRule j) {
        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> new IdTokenClientAssertion("missing").get());
        assertThat(e.getMessage(), containsString("'missing' was not found in the global Jenkins credentials"));
    }

    @Test
    void credentialOfTheWrongTypeGivesClearError(JenkinsRule j) throws Exception {
        addSystemCredentials(
                new UsernamePasswordCredentialsImpl(CredentialsScope.SYSTEM, "token", "", "user", "password1234"));

        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> new IdTokenClientAssertion("token").get());
        assertThat(e.getMessage(), containsString("'token' is not a Secret text credential"));
    }

    @Test
    void emptyTokenGivesClearError(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("")));

        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> new IdTokenClientAssertion("token").get());
        assertThat(e.getMessage(), containsString("'token' supplied an empty token"));
    }

    @Test
    void consumersGetAClientAssertionCredential(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("jwt")));
        addSystemCredentials(federated("sp", "token"));

        assertInstanceOf(ClientAssertionCredential.class, AzureCredentials.getSystemCredentialById("sp"));
        AzureBaseCredentials credential = AzureCredentialUtil.getCredential(null, "sp");
        assertInstanceOf(ClientAssertionCredential.class, AzureCredentials.getTokenCredential(credential));
        assertInstanceOf(ClientAssertionCredential.class, AzureCredentials.getCredentialById(null, "sp"));
        // What azure-vm-agents and others use; building the client does not contact Azure
        assertNotNull(AzureResourceManagerCache.get("sp", SUBSCRIPTION));
    }

    @Test
    void secretAndCertificateTakePrecedence(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("jwt")));
        AzureCredentials credentials = new AzureCredentials(
                CredentialsScope.GLOBAL, "sp", "", SUBSCRIPTION, CLIENT_ID, Secret.fromString("secret"));
        credentials.setTenant(TENANT);
        credentials.setIdTokenCredentialsId("token");
        addSystemCredentials(credentials);

        assertInstanceOf(
                com.azure.identity.ClientSecretCredential.class, AzureCredentials.getSystemCredentialById("sp"));
    }

    @Test
    void missingIdTokenCredentialFailsWhenTheTokenCredentialIsBuilt(JenkinsRule j) throws Exception {
        addSystemCredentials(federated("sp", "missing"));

        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> AzureCredentials.getSystemCredentialById("sp"));
        assertThat(e.getMessage(), containsString("'missing' was not found"));
    }

    @Test
    void onlyCredentialsAtTheJenkinsRootMayUseAnIdToken(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("jwt")));
        Folder folder = j.jenkins.createProject(Folder.class, "folder");
        FreeStyleProject project = folder.createProject(FreeStyleProject.class, "project");
        CredentialsStore folderStore = null;
        for (CredentialsStore store : CredentialsProvider.lookupStores(folder)) {
            if (store.getContext() == folder) {
                folderStore = store;
            }
        }
        assertNotNull(folderStore);
        folderStore.addCredentials(Domain.global(), federated("folder-sp", "token"));

        AzureBaseCredentials inFolder = AzureCredentialUtil.getCredential(project, "folder-sp");
        assertNotNull(inFolder);
        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> AzureCredentials.getTokenCredential(inFolder));
        assertThat(e.getMessage(), containsString("only be used by an Azure Service Principal stored in the global"));

        // Nor may credentials that are not stored anywhere
        assertThrows(IllegalStateException.class, () -> AzureCredentials.getTokenCredential(federated("x", "token")));

        AzureCredentials.DescriptorImpl descriptor =
                j.jenkins.getDescriptorByType(AzureCredentials.DescriptorImpl.class);
        FormValidation verify = descriptor.doVerifyConfiguration(
                folder, SUBSCRIPTION, CLIENT_ID, "", "", "token", TENANT, "Azure", "", "", "", "");
        assertEquals(FormValidation.Kind.ERROR, verify.kind);
        assertThat(verify.getMessage(), containsString("only be used by an Azure Service Principal"));
        assertEquals(FormValidation.Kind.ERROR, descriptor.doCheckIdTokenCredentialsId(folder, "token").kind);
        assertThat(optionValues(descriptor.doFillIdTokenCredentialsIdItems(folder, "")), not(hasItem("token")));
        assertThat(optionValues(descriptor.doFillIdTokenCredentialsIdItems(null, "")), hasItem("token"));
    }

    @Test
    void verifyReportsAMissingIdTokenCredential(JenkinsRule j) {
        AzureCredentials.DescriptorImpl descriptor =
                j.jenkins.getDescriptorByType(AzureCredentials.DescriptorImpl.class);
        FormValidation verify = descriptor.doVerifyConfiguration(
                null, SUBSCRIPTION, CLIENT_ID, "", "", "missing", TENANT, "Azure", "", "", "", "");
        assertEquals(FormValidation.Kind.ERROR, verify.kind);
        assertThat(verify.getMessage(), containsString("was not found"));
    }

    @Test
    void sendsTheIdTokenAsTheClientAssertion(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("one")));
        FakeEntra entra = new FakeEntra();
        TokenCredential credential = IdTokenClientAssertion.buildTokenCredential(
                CLIENT_ID, TENANT, "https://login.microsoftonline.com/", "token", entra);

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
    void worksWithAnOpenIdConnectIdToken(JenkinsRule j) throws Exception {
        IdTokenStringCredentials idToken = new IdTokenStringCredentials(CredentialsScope.SYSTEM, "oidc", "");
        idToken.setAudience("api://AzureADTokenExchange");
        addSystemCredentials(idToken);

        String jwt = new IdTokenClientAssertion("oidc").get();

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
    void configurationAsCodeRoundTrip(JenkinsRule j) throws Exception {
        ConfigurationAsCode.get()
                .configureWith(YamlSource.of(new ByteArrayInputStream(
                        """
                        credentials:
                          system:
                            domainCredentials:
                              - credentials:
                                  - idToken:
                                      id: "oidc"
                                      scope: SYSTEM
                                      audience: "api://AzureADTokenExchange"
                                  - azure:
                                      id: "federated"
                                      scope: GLOBAL
                                      description: "Workload identity federation"
                                      subscriptionId: "%s"
                                      clientId: "%s"
                                      tenant: "%s"
                                      azureEnvironmentName: "Azure"
                                      idTokenCredentialsId: "oidc"
                        """.formatted(SUBSCRIPTION, CLIENT_ID, TENANT).getBytes(StandardCharsets.UTF_8))));

        AzureCredentials credentials = (AzureCredentials) AzureCredentialUtil.getCredential(null, "federated");
        assertNotNull(credentials);
        assertFederated(credentials);
        assertInstanceOf(ClientAssertionCredential.class, AzureCredentials.getSystemCredentialById("federated"));

        ConfigurationContext context = new ConfigurationContext(ConfiguratorRegistry.get());
        @SuppressWarnings("unchecked")
        Configurator<AzureCredentials> configurator = context.lookupOrFail(AzureCredentials.class);
        CNode exported = configurator.describe(credentials, context);
        assertNotNull(exported);
        assertThat(Util.toYamlString(exported), containsString("idTokenCredentialsId: \"oidc\""));

        AzureCredentials reconfigured = configurator.configure(exported, context);
        assertFederated(reconfigured);
        assertEquals("federated", reconfigured.getId());
    }

    private static void assertFederated(AzureCredentials credentials) {
        assertEquals(SUBSCRIPTION, credentials.getSubscriptionId());
        assertEquals(CLIENT_ID, credentials.getClientId());
        assertEquals(TENANT, credentials.getTenant());
        assertEquals("Azure", credentials.getAzureEnvironmentName());
        assertEquals("oidc", credentials.getIdTokenCredentialsId());
        assertEquals("", credentials.getPlainClientSecret());
    }

    private static AzureCredentials federated(String id, String idTokenCredentialsId) {
        AzureCredentials credentials =
                new AzureCredentials(CredentialsScope.GLOBAL, id, "", SUBSCRIPTION, CLIENT_ID, (Secret) null);
        credentials.setTenant(TENANT);
        credentials.setIdTokenCredentialsId(idTokenCredentialsId);
        return credentials;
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
