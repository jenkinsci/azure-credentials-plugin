package com.microsoft.azure.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.azure.core.credential.TokenCredential;
import com.azure.core.management.AzureEnvironment;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.microsoft.azure.util.authentication.CertificateAuthentication;
import com.microsoft.azure.util.authentication.ClientSecretAuthentication;
import com.microsoft.azure.util.authentication.IdTokenAuthentication;
import com.microsoft.azure.util.authentication.ServicePrincipalAuthentication;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.util.FormValidation;
import hudson.util.Secret;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class EndpointOverridesTest {

    private static final String TENANT = "11111111-1111-1111-1111-111111111111";
    private static final String CLIENT_ID = "22222222-2222-2222-2222-222222222222";
    private static final String SUBSCRIPTION = "33333333-3333-3333-3333-333333333333";

    private static final String MANAGEMENT = "https://management.example.com/";
    private static final String LOGIN = "https://login.example.com/";
    private static final String RESOURCE_MANAGER = "https://arm.example.com/";
    private static final String GRAPH = "https://graph.example.com/";

    @Test
    void anIdTokenUsesTheEndpointsOfTheEnvironment(JenkinsRule j) {
        AzureEnvironment environment =
                withOverrides(new IdTokenAuthentication("token")).getAzureEnvironment();

        assertEquals(AzureEnvironment.AZURE.getActiveDirectoryEndpoint(), environment.getActiveDirectoryEndpoint());
        assertEquals(AzureEnvironment.AZURE.getManagementEndpoint(), environment.getManagementEndpoint());
        assertEquals(AzureEnvironment.AZURE.getResourceManagerEndpoint(), environment.getResourceManagerEndpoint());
        assertEquals(AzureEnvironment.AZURE.getGraphEndpoint(), environment.getGraphEndpoint());
    }

    @Test
    void clientSecretsAndCertificatesUseTheOverrides(JenkinsRule j) {
        for (ServicePrincipalAuthentication authentication : List.of(
                new ClientSecretAuthentication(Secret.fromString("secret")), new CertificateAuthentication("cert"))) {
            AzureEnvironment environment = withOverrides(authentication).getAzureEnvironment();

            assertEquals(LOGIN, environment.getActiveDirectoryEndpoint());
            assertEquals(MANAGEMENT, environment.getManagementEndpoint());
            assertEquals(RESOURCE_MANAGER, environment.getResourceManagerEndpoint());
            assertEquals(GRAPH, environment.getGraphEndpoint());
        }
    }

    @Test
    void changingTheAuthenticationChangesTheEndpoints(JenkinsRule j) {
        AzureCredentials credentials = withOverrides(new ClientSecretAuthentication(Secret.fromString("secret")));
        assertEquals(LOGIN, credentials.getAzureEnvironment().getActiveDirectoryEndpoint());

        credentials.setAuthentication(new IdTokenAuthentication("token"));
        assertEquals(
                AzureEnvironment.AZURE.getActiveDirectoryEndpoint(),
                credentials.getAzureEnvironment().getActiveDirectoryEndpoint());

        credentials.setAuthentication(new CertificateAuthentication("cert"));
        assertEquals(LOGIN, credentials.getAzureEnvironment().getActiveDirectoryEndpoint());
    }

    @Test
    void everyWayOfAuthenticatingWithAnIdTokenUsesTheEnvironmentsAuthorityHost(JenkinsRule j) throws Exception {
        RecordingIdToken.AUTHORITY_HOSTS.clear();
        AzureCredentials credentials = withOverrides(new RecordingIdToken());
        SystemCredentialsProvider.getInstance()
                .getCredentials()
                .add(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("jwt")));
        SystemCredentialsProvider.getInstance().getCredentials().add(credentials);
        SystemCredentialsProvider.getInstance().save();

        assertThrows(Recorded.class, () -> AzureCredentials.getTokenCredential(credentials));
        assertThrows(Recorded.class, () -> AzureCredentials.getSystemCredentialById("sp"));
        FormValidation verify = AzureCredentials.DescriptorImpl.verifyConfiguration(
                null,
                new RecordingIdToken(),
                SUBSCRIPTION,
                CLIENT_ID,
                TENANT,
                "Azure",
                MANAGEMENT,
                LOGIN,
                RESOURCE_MANAGER,
                GRAPH);
        assertEquals(FormValidation.Kind.ERROR, verify.kind);

        String login = AzureEnvironment.AZURE.getActiveDirectoryEndpoint();
        assertEquals(List.of(login, login, login), RecordingIdToken.AUTHORITY_HOSTS);
    }

    private static AzureCredentials withOverrides(ServicePrincipalAuthentication authentication) {
        AzureCredentials credentials = new AzureCredentials(CredentialsScope.SYSTEM, "sp", "", SUBSCRIPTION, CLIENT_ID);
        credentials.setTenant(TENANT);
        credentials.setAzureEnvironmentName("Azure");
        credentials.setManagementEndpoint(MANAGEMENT);
        credentials.setActiveDirectoryEndpoint(LOGIN);
        credentials.setResourceManagerEndpoint(RESOURCE_MANAGER);
        credentials.setGraphEndpoint(GRAPH);
        credentials.setAuthentication(authentication);
        return credentials;
    }

    /**
     * An ID token authentication that records the authority host it is given, instead of contacting it.
     */
    private static final class RecordingIdToken extends IdTokenAuthentication {
        private static final List<String> AUTHORITY_HOSTS = new CopyOnWriteArrayList<>();

        RecordingIdToken() {
            super("token");
        }

        @NonNull
        @Override
        public TokenCredential createTokenCredential(
                String clientId, String tenant, String authorityHost, @CheckForNull AzureCredentials credentials) {
            AUTHORITY_HOSTS.add(authorityHost);
            throw new Recorded();
        }
    }

    private static final class Recorded extends IllegalStateException {}
}
