package com.microsoft.azure.util;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import com.azure.identity.ClientAssertionCredential;
import com.microsoft.azure.util.authentication.CertificateAuthentication;
import com.microsoft.azure.util.authentication.ClientSecretAuthentication;
import com.microsoft.azure.util.authentication.IdTokenAuthentication;
import io.jenkins.plugins.casc.ConfigurationAsCode;
import io.jenkins.plugins.casc.ConfigurationContext;
import io.jenkins.plugins.casc.Configurator;
import io.jenkins.plugins.casc.ConfiguratorRegistry;
import io.jenkins.plugins.casc.misc.Util;
import io.jenkins.plugins.casc.model.CNode;
import io.jenkins.plugins.casc.yaml.YamlSource;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

/**
 * Reads {@code migrated.yaml}, which {@code docs/migrate-jcasc.py} made from {@code old-format.yaml}.
 */
@WithJenkins
class AzureCredentialsConfigurationAsCodeTest {

    private static final String TENANT = "11111111-1111-1111-1111-111111111111";
    private static final String CLIENT_ID = "22222222-2222-2222-2222-222222222222";
    private static final String SUBSCRIPTION = "33333333-3333-3333-3333-333333333333";

    @Test
    void readsEachKindOfAuthentication(JenkinsRule j) throws Exception {
        configure();

        AzureCredentials secret = credentials("secret");
        assertEquals(
                "the-secret",
                assertInstanceOf(ClientSecretAuthentication.class, secret.getAuthentication())
                        .getSecret()
                        .getPlainText());
        assertEquals("the-secret", secret.getPlainClientSecret());
        assertEquals(SUBSCRIPTION, secret.getSubscriptionId());
        assertEquals(CLIENT_ID, secret.getClientId());
        assertEquals(TENANT, secret.getTenant());

        AzureCredentials certificate = credentials("certificate");
        assertEquals(
                "cert",
                assertInstanceOf(CertificateAuthentication.class, certificate.getAuthentication())
                        .getCredentialsId());

        AzureCredentials federated = credentials("federated");
        assertEquals(
                "oidc",
                assertInstanceOf(IdTokenAuthentication.class, federated.getAuthentication())
                        .getCredentialsId());
        assertEquals("oidc", federated.getIdTokenCredentialsId());
        assertInstanceOf(ClientAssertionCredential.class, AzureCredentials.getSystemCredentialById("federated"));

        assertEquals("another-secret", credentials("secret-wins").getPlainClientSecret());
    }

    @Test
    void exportsAndReadsBackTheAuthentication(JenkinsRule j) throws Exception {
        configure();
        ConfigurationContext context = new ConfigurationContext(ConfiguratorRegistry.get());
        @SuppressWarnings("unchecked")
        Configurator<AzureCredentials> configurator = context.lookupOrFail(AzureCredentials.class);

        for (String id : new String[] {"secret", "certificate", "federated"}) {
            AzureCredentials credentials = credentials(id);
            CNode exported = configurator.describe(credentials, context);
            assertNotNull(exported, id);
            AzureCredentials reconfigured = configurator.configure(exported, context);
            assertEquals(id, reconfigured.getId());
            assertEquals(
                    credentials.getAuthentication().getClass(),
                    reconfigured.getAuthentication().getClass());
            assertEquals(credentials.getPlainClientSecret(), reconfigured.getPlainClientSecret());
            assertEquals(credentials.getCertificateId(), reconfigured.getCertificateId());
            assertEquals(credentials.getIdTokenCredentialsId(), reconfigured.getIdTokenCredentialsId());
            assertEquals(credentials.getTenant(), reconfigured.getTenant());
        }

        String federated = Util.toYamlString(configurator.describe(credentials("federated"), context));
        assertThat(federated, containsString("""
                authentication:
                  idToken:
                    credentialsId: "oidc"
                """));
        String certificate = Util.toYamlString(configurator.describe(credentials("certificate"), context));
        assertThat(certificate, containsString("""
                authentication:
                  certificate:
                    credentialsId: "cert"
                """));
        String secret = Util.toYamlString(configurator.describe(credentials("secret"), context));
        assertThat(secret, containsString("""
                authentication:
                  clientSecret:
                    secret: \""""));
    }

    private static void configure() throws Exception {
        ConfigurationAsCode.get()
                .configureWith(YamlSource.of(AzureCredentialsConfigurationAsCodeTest.class.getResourceAsStream(
                        "AzureCredentialsConfigurationAsCodeTest/migrated.yaml")));
    }

    private static AzureCredentials credentials(String id) {
        AzureCredentials credentials = (AzureCredentials) AzureCredentialUtil.getCredential(null, id);
        assertNotNull(credentials, id);
        return credentials;
    }
}
