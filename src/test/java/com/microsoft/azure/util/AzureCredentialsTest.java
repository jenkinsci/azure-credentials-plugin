package com.microsoft.azure.util;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.azure.core.credential.TokenCredential;
import com.azure.core.credential.TokenRequestContext;
import com.azure.identity.ClientCertificateCredential;
import com.azure.identity.ClientSecretCredential;
import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SecretBytes;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.domains.DomainRequirement;
import com.cloudbees.plugins.credentials.impl.CertificateCredentialsImpl;
import com.microsoft.azure.util.authentication.CertificateAuthentication;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.model.ItemGroup;
import hudson.util.Secret;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.commons.io.IOUtils;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.TestExtension;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.springframework.security.core.Authentication;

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
    void getSystemCredentialByIdTakesTheCertificateOnlyFromJenkins(JenkinsRule j) throws Exception {
        AzureCredentials servicePrincipal = new AzureCredentials(
                CredentialsScope.GLOBAL, "sp", "", "subscription", "client", Secret.fromString(""));
        servicePrincipal.setTenant(TENANT);
        servicePrincipal.setAuthentication(new CertificateAuthentication("elsewhere"));
        SystemCredentialsProvider.getInstance().getCredentials().add(servicePrincipal);
        SystemCredentialsProvider.getInstance().save();
        CertificateProvider other =
                j.jenkins.getExtensionList(CredentialsProvider.class).get(CertificateProvider.class);

        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> AzureCredentials.getSystemCredentialById("sp"));
        assertThat(e.getMessage(), containsString("elsewhere"));
        assertEquals(0, other.lookups.get());

        // other lookups still take the certificate from any credentials provider
        assertInstanceOf(ClientCertificateCredential.class, AzureCredentials.getCredentialById(null, "sp"));
        assertTrue(other.lookups.get() > 0);
    }

    @TestExtension("getSystemCredentialByIdTakesTheCertificateOnlyFromJenkins")
    public static class CertificateProvider extends CredentialsProvider {
        private final AtomicInteger lookups = new AtomicInteger();

        @NonNull
        @Override
        public <C extends Credentials> List<C> getCredentialsInItemGroup(
                @NonNull Class<C> type,
                ItemGroup itemGroup,
                Authentication authentication,
                @NonNull List<DomainRequirement> domainRequirements) {
            lookups.incrementAndGet();
            CertificateCredentialsImpl elsewhere;
            try {
                elsewhere = certificate("elsewhere");
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            return type.isInstance(elsewhere) ? List.of(type.cast(elsewhere)) : List.of();
        }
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

    private static CertificateCredentialsImpl certificate(String id) throws IOException {
        String pfx = IOUtils.toString(
                AzureCredentialsTest.class.getResourceAsStream("/com/microsoft/jenkins/keyvault/cert.pfx.b64"),
                StandardCharsets.UTF_8);
        return new CertificateCredentialsImpl(
                CredentialsScope.GLOBAL,
                id,
                "",
                "123456",
                new CertificateCredentialsImpl.UploadedKeyStoreSource(
                        null, SecretBytes.fromRawBytes(Base64.getMimeDecoder().decode(pfx))));
    }

    private static void addCertificateServicePrincipal() throws Exception {
        CertificateCredentialsImpl certificate = certificate("cert");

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
