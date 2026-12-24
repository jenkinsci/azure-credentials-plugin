package com.microsoft.azure.util;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import com.azure.core.credential.TokenCredential;
import com.azure.core.credential.TokenRequestContext;
import com.azure.identity.ClientCertificateCredential;
import com.azure.identity.ClientSecretCredential;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SecretBytes;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.impl.CertificateCredentialsImpl;
import com.microsoft.azure.util.authentication.CertificateAuthentication;
import hudson.util.Secret;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import org.apache.commons.io.IOUtils;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class AzureCredentialsTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000000";

    @Test
    void getSystemCredentialByIdWithClientSecret(JenkinsRule j) throws Exception {
        AzureCredentials servicePrincipal = new AzureCredentials(
                CredentialsScope.GLOBAL, "sp", "", "subscription", "client", Secret.fromString("secret"));
        servicePrincipal.setTenant(TENANT);
        SystemCredentialsProvider.getInstance().getCredentials().add(servicePrincipal);
        SystemCredentialsProvider.getInstance().save();

        TokenCredential credential = AzureCredentials.getSystemCredentialById("sp");

        assertInstanceOf(ClientSecretCredential.class, credential);
    }

    @Test
    void getSystemCredentialByIdWithCertificate(JenkinsRule j) throws Exception {
        addCertificateServicePrincipal();

        TokenCredential credential = AzureCredentials.getSystemCredentialById("sp");

        assertInstanceOf(ClientCertificateCredential.class, credential);
    }

    @Test
    void certificateCredentialCanLoadPasswordProtectedKey(JenkinsRule j) throws Exception {
        addCertificateServicePrincipal();

        TokenCredential credential = AzureCredentials.getSystemCredentialById("sp");

        // The certificate is parsed before any request is sent. The token request itself is expected to fail
        // (fake tenant and client, unreachable authority), but not because the private key could not be read.
        String failure = "";
        try {
            credential
                    .getToken(new TokenRequestContext().addScopes("https://vault.azure.net/.default"))
                    .block(Duration.ofSeconds(30));
        } catch (RuntimeException e) {
            StringBuilder messages = new StringBuilder();
            for (Throwable t = e; t != null; t = t.getCause()) {
                messages.append(t).append('\n');
            }
            failure = messages.toString();
        }
        assertFalse(failure.contains("Failed to parse the certificate"), failure);
    }

    private static void addCertificateServicePrincipal() throws Exception {
        String pfx = IOUtils.toString(
                AzureCredentialsTest.class.getResourceAsStream("/com/microsoft/jenkins/keyvault/cert.pfx.b64"),
                StandardCharsets.UTF_8);
        CertificateCredentialsImpl certificate = new CertificateCredentialsImpl(
                CredentialsScope.GLOBAL,
                "cert",
                "",
                "123456",
                new CertificateCredentialsImpl.UploadedKeyStoreSource(
                        null, SecretBytes.fromRawBytes(Base64.getMimeDecoder().decode(pfx))));

        AzureCredentials servicePrincipal = new AzureCredentials(
                CredentialsScope.GLOBAL, "sp", "", "subscription", "client", Secret.fromString(""));
        servicePrincipal.setTenant(TENANT);
        servicePrincipal.setAuthentication(new CertificateAuthentication("cert"));
        servicePrincipal.setActiveDirectoryEndpoint("https://127.0.0.1:1/");

        SystemCredentialsProvider.getInstance().getCredentials().add(certificate);
        SystemCredentialsProvider.getInstance().getCredentials().add(servicePrincipal);
        SystemCredentialsProvider.getInstance().save();
    }
}
