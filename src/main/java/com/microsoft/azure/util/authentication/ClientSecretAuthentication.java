package com.microsoft.azure.util.authentication;

import com.azure.core.credential.TokenCredential;
import com.azure.identity.ClientSecretCredentialBuilder;
import com.microsoft.azure.util.AzureCredentials;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.model.Item;
import hudson.util.FormValidation;
import hudson.util.Secret;
import io.jenkins.plugins.azuresdk.HttpClientRetriever;
import java.io.Serial;
import org.apache.commons.lang3.StringUtils;
import org.jenkinsci.Symbol;
import org.kohsuke.stapler.AncestorInPath;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.verb.POST;

/**
 * Authenticates with a client secret of the application.
 */
public class ClientSecretAuthentication extends ServicePrincipalAuthentication {

    @Serial
    private static final long serialVersionUID = 1L;

    private final Secret secret;

    @DataBoundConstructor
    public ClientSecretAuthentication(Secret secret) {
        this.secret = secret != null ? secret : Secret.fromString("");
    }

    @NonNull
    public Secret getSecret() {
        return secret;
    }

    @Override
    public boolean isConfigured() {
        return StringUtils.isNotEmpty(secret.getPlainText());
    }

    @NonNull
    @Override
    public TokenCredential createTokenCredential(
            String clientId, String tenant, String authorityHost, @CheckForNull AzureCredentials credentials) {
        return new ClientSecretCredentialBuilder()
                .clientId(clientId)
                .clientSecret(secret.getPlainText())
                .tenantId(tenant)
                .authorityHost(authorityHost)
                .httpClient(HttpClientRetriever.get())
                .build();
    }

    @Extension(ordinal = 2)
    @Symbol("clientSecret")
    public static class DescriptorImpl extends ServicePrincipalAuthenticationDescriptor {
        @NonNull
        @Override
        public String getDisplayName() {
            return Messages.ClientSecretAuthentication_DisplayName();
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
                @QueryParameter String secret) {
            return verify(
                    owner,
                    new ClientSecretAuthentication(Secret.fromString(secret)),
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
