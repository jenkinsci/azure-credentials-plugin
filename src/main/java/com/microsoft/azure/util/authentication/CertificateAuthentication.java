package com.microsoft.azure.util.authentication;

import com.azure.core.credential.TokenCredential;
import com.azure.identity.ClientCertificateCredentialBuilder;
import com.cloudbees.plugins.credentials.CredentialsMatchers;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.common.StandardCertificateCredentials;
import com.cloudbees.plugins.credentials.common.StandardListBoxModel;
import com.microsoft.azure.util.AzureCredentials;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.Util;
import hudson.model.Item;
import hudson.security.ACL;
import hudson.security.AccessControlled;
import hudson.util.FormValidation;
import hudson.util.ListBoxModel;
import hudson.util.Secret;
import io.jenkins.plugins.azuresdk.HttpClientRetriever;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.Serial;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Collections;
import jenkins.model.Jenkins;
import org.jenkinsci.Symbol;
import org.kohsuke.stapler.AncestorInPath;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.verb.POST;
import org.springframework.security.core.Authentication;

/**
 * Authenticates with a certificate of the application, a PKCS#12 certificate credential stored in Jenkins.
 */
public class CertificateAuthentication extends ServicePrincipalAuthentication {

    @Serial
    private static final long serialVersionUID = 1L;

    private final String credentialsId;

    /**
     * @param credentialsId the ID of the certificate credentials
     */
    @DataBoundConstructor
    public CertificateAuthentication(String credentialsId) {
        this.credentialsId = Util.fixEmptyAndTrim(credentialsId);
    }

    @CheckForNull
    public String getCredentialsId() {
        return credentialsId;
    }

    @Override
    public boolean isConfigured() {
        return credentialsId != null;
    }

    /**
     * Finds the certificate, as the system first and then as the current user.
     *
     * @return the certificate, or {@code null} if none is selected or it was not found
     */
    @CheckForNull
    public StandardCertificateCredentials getCertificate() {
        if (credentialsId == null) {
            return null;
        }
        StandardCertificateCredentials certificate = lookup(ACL.SYSTEM2);
        if (certificate == null) {
            certificate = lookup(Jenkins.getAuthentication2());
        }
        return certificate;
    }

    private StandardCertificateCredentials lookup(Authentication authentication) {
        return CredentialsMatchers.firstOrNull(
                CredentialsProvider.lookupCredentialsInItemGroup(
                        StandardCertificateCredentials.class, Jenkins.get(), authentication, Collections.emptyList()),
                CredentialsMatchers.withId(credentialsId));
    }

    @NonNull
    @Override
    public TokenCredential createTokenCredential(
            String clientId, String tenant, String authorityHost, @CheckForNull AzureCredentials credentials) {
        checkConfigured();
        return createTokenCredential(getCertificate(), clientId, tenant, authorityHost);
    }

    @NonNull
    @Override
    public TokenCredential createSystemTokenCredential(
            String clientId, String tenant, String authorityHost, @NonNull AzureCredentials credentials) {
        checkConfigured();
        StandardCertificateCredentials certificate = CredentialsMatchers.firstOrNull(
                systemCredentials(StandardCertificateCredentials.class), CredentialsMatchers.withId(credentialsId));
        return createTokenCredential(certificate, clientId, tenant, authorityHost);
    }

    private void checkConfigured() {
        if (credentialsId == null) {
            throw new IllegalStateException(com.microsoft.azure.util.Messages.Azure_Authentication_Missing(
                    getDescriptor().getDisplayName()));
        }
    }

    private TokenCredential createTokenCredential(
            StandardCertificateCredentials certificate, String clientId, String tenant, String authorityHost) {
        if (certificate == null) {
            throw new IllegalStateException(Messages.CertificateAuthentication_NotFound(credentialsId));
        }
        String password = Secret.toString(certificate.getPassword());
        byte[] pkcs12;
        try {
            pkcs12 = toPkcs12(certificate.getKeyStore(), password);
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException(Messages.CertificateAuthentication_Unreadable(credentialsId), e);
        }
        return new ClientCertificateCredentialBuilder()
                .clientId(clientId)
                .pfxCertificate(new ByteArrayInputStream(pkcs12))
                .clientCertificatePassword(password)
                .tenantId(tenant)
                .authorityHost(authorityHost)
                .httpClient(HttpClientRetriever.get())
                .build();
    }

    private static byte[] toPkcs12(KeyStore keyStore, String password) throws IOException, GeneralSecurityException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        keyStore.store(out, password.toCharArray());
        return out.toByteArray();
    }

    @Extension(ordinal = 1)
    @Symbol("certificate")
    public static class DescriptorImpl extends ServicePrincipalAuthenticationDescriptor {
        @NonNull
        @Override
        public String getDisplayName() {
            return Messages.CertificateAuthentication_DisplayName();
        }

        @POST
        public ListBoxModel doFillCredentialsIdItems(@AncestorInPath Item owner, @QueryParameter String credentialsId) {
            StandardListBoxModel model = new StandardListBoxModel();
            model.add(Messages.CertificateAuthentication_Select(), "");
            AccessControlled context = owner == null ? Jenkins.get() : owner;
            if (!context.hasPermission(CredentialsProvider.CREATE)
                    && !context.hasPermission(CredentialsProvider.UPDATE)) {
                return model.includeCurrentValue(credentialsId);
            }
            return model.includeAs(Jenkins.getAuthentication2(), owner, StandardCertificateCredentials.class)
                    .includeAs(ACL.SYSTEM2, owner, StandardCertificateCredentials.class)
                    .includeCurrentValue(credentialsId);
        }

        @POST
        public FormValidation doVerifyConfiguration(
                @AncestorInPath Item owner,
                @QueryParameter String subscriptionId,
                @QueryParameter String clientId,
                @QueryParameter String tenant,
                @QueryParameter String azureEnvironmentName,
                @QueryParameter String serviceManagementURL,
                @QueryParameter String authenticationEndpoint,
                @QueryParameter String resourceManagerEndpoint,
                @QueryParameter String graphEndpoint,
                @QueryParameter String credentialsId) {
            return verify(
                    owner,
                    new CertificateAuthentication(credentialsId),
                    subscriptionId,
                    clientId,
                    tenant,
                    azureEnvironmentName,
                    serviceManagementURL,
                    authenticationEndpoint,
                    resourceManagerEndpoint,
                    graphEndpoint);
        }
    }
}
