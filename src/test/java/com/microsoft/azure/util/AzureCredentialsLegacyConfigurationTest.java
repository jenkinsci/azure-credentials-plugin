package com.microsoft.azure.util;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.microsoft.azure.util.authentication.CertificateAuthentication;
import com.microsoft.azure.util.authentication.ClientSecretAuthentication;
import com.microsoft.azure.util.authentication.IdTokenAuthentication;
import com.microsoft.azure.util.authentication.ServicePrincipalAuthentication;
import hudson.XmlFile;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import jenkins.model.Jenkins;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.jvnet.hudson.test.recipes.LocalData;

/**
 * Loads credentials saved before the authentication could be chosen, when a client secret, a certificate ID and an ID
 * token credentials ID were saved side by side.
 */
@WithJenkins
class AzureCredentialsLegacyConfigurationTest {

    @Test
    @LocalData
    void oldConfigurationLoads(JenkinsRule j) throws Exception {
        ClientSecretAuthentication secret =
                assertInstanceOf(ClientSecretAuthentication.class, authentication("secret"));
        assertEquals("the-secret", secret.getSecret().getPlainText());
        assertEquals("the-secret", credentials("secret").getPlainClientSecret());

        CertificateAuthentication certificate =
                assertInstanceOf(CertificateAuthentication.class, authentication("certificate"));
        assertEquals("cert", certificate.getCredentialsId());
        assertEquals("cert", credentials("certificate").getCertificateId());
        assertEquals("", credentials("certificate").getPlainClientSecret());

        IdTokenAuthentication idToken = assertInstanceOf(IdTokenAuthentication.class, authentication("id-token"));
        assertEquals("oidc", idToken.getCredentialsId());
        assertEquals("oidc", credentials("id-token").getIdTokenCredentialsId());
        assertNull(credentials("id-token").getCertificateId());

        assertEquals(
                "the-secret",
                assertInstanceOf(ClientSecretAuthentication.class, authentication("secret-and-certificate"))
                        .getSecret()
                        .getPlainText());
        assertNull(credentials("secret-and-certificate").getCertificateId());

        assertEquals(
                "cert",
                assertInstanceOf(CertificateAuthentication.class, authentication("certificate-and-id-token"))
                        .getCredentialsId());
        assertNull(credentials("certificate-and-id-token").getIdTokenCredentialsId());

        assertEquals(
                "",
                assertInstanceOf(ClientSecretAuthentication.class, authentication("nothing"))
                        .getSecret()
                        .getPlainText());

        AzureCredentials federated = credentials("id-token");
        assertEquals("33333333-3333-3333-3333-333333333333", federated.getSubscriptionId());
        assertEquals("22222222-2222-2222-2222-222222222222", federated.getClientId());
        assertEquals("11111111-1111-1111-1111-111111111111", federated.getTenant());
        assertEquals("Azure", federated.getAzureEnvironmentName());
    }

    @Test
    @LocalData("oldConfigurationLoads")
    void savingWritesTheAuthentication(JenkinsRule j) throws Exception {
        SystemCredentialsProvider.getInstance().save();

        String xml =
                Files.readString(new File(j.jenkins.getRootDir(), "credentials.xml").toPath(), StandardCharsets.UTF_8);
        assertThat(xml, containsString("<authentication class=\"" + IdTokenAuthentication.class.getName() + "\">"));
        assertThat(xml, containsString("<credentialsId>oidc</credentialsId>"));
        assertThat(xml, containsString("<authentication class=\"" + CertificateAuthentication.class.getName()));

        SystemCredentialsProvider reloaded = (SystemCredentialsProvider)
                new XmlFile(Jenkins.XSTREAM2, new File(j.jenkins.getRootDir(), "credentials.xml")).read();
        assertEquals("oidc", find(reloaded, "id-token").getIdTokenCredentialsId());
        assertEquals("cert", find(reloaded, "certificate").getCertificateId());
        assertEquals("the-secret", find(reloaded, "secret").getPlainClientSecret());
    }

    private static AzureCredentials find(SystemCredentialsProvider provider, String id) {
        return provider.getCredentials().stream()
                .filter(c -> c instanceof AzureCredentials a && a.getId().equals(id))
                .map(AzureCredentials.class::cast)
                .findFirst()
                .orElseThrow();
    }

    private static AzureCredentials credentials(String id) {
        AzureCredentials credentials = (AzureCredentials) AzureCredentialUtil.getCredential(null, id);
        assertNotNull(credentials, id);
        return credentials;
    }

    private static ServicePrincipalAuthentication authentication(String id) {
        return credentials(id).getAuthentication();
    }
}
