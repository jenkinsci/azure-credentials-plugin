package com.microsoft.azure.util;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import com.azure.core.credential.TokenCredential;
import com.azure.identity.ClientCertificateCredential;
import com.azure.identity.ClientSecretCredential;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SecretBytes;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.impl.CertificateCredentialsImpl;
import hudson.util.Secret;
import java.nio.charset.StandardCharsets;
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
        String pfx = IOUtils.toString(
                getClass().getResourceAsStream("/com/microsoft/jenkins/keyvault/cert.pfx.b64"), StandardCharsets.UTF_8);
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
        servicePrincipal.setCertificateId("cert");

        SystemCredentialsProvider.getInstance().getCredentials().add(certificate);
        SystemCredentialsProvider.getInstance().getCredentials().add(servicePrincipal);
        SystemCredentialsProvider.getInstance().save();

        TokenCredential credential = AzureCredentials.getSystemCredentialById("sp");

        assertInstanceOf(ClientCertificateCredential.class, credential);
    }
}
