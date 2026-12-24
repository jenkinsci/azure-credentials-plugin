package com.microsoft.azure.util.authentication;

import com.azure.core.credential.TokenCredential;
import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.common.StandardListBoxModel;
import com.microsoft.azure.util.AzureCredentials;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.Util;
import hudson.model.Item;
import hudson.security.AccessControlled;
import hudson.util.FormValidation;
import hudson.util.ListBoxModel;
import io.jenkins.plugins.azuresdk.HttpClientRetriever;
import java.io.Serial;
import java.util.List;
import jenkins.model.Jenkins;
import org.apache.commons.lang3.StringUtils;
import org.jenkinsci.Symbol;
import org.jenkinsci.plugins.plaincredentials.StringCredentials;
import org.kohsuke.stapler.AncestorInPath;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.verb.POST;

/**
 * Authenticates with an ID token, for workload identity federation: the secret of a secret text credential in the
 * global Jenkins credentials, such as an OpenID Connect id token from the OpenID Connect Provider plugin, is sent as
 * the client assertion. No client secret or certificate is stored in Jenkins.
 * <p>
 * Only Azure credentials stored in the global credentials of the Jenkins root may authenticate this way, because the
 * ID token is looked up there: whoever can configure credentials in a folder could otherwise borrow the identity of
 * the Jenkins root.
 */
public class IdTokenAuthentication extends ServicePrincipalAuthentication {

    @Serial
    private static final long serialVersionUID = 1L;

    private final String credentialsId;

    /**
     * @param credentialsId the ID of the secret text credential that supplies the ID token
     */
    @DataBoundConstructor
    public IdTokenAuthentication(String credentialsId) {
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

    @NonNull
    @Override
    public TokenCredential createTokenCredential(String clientId, String tenant, String authorityHost) {
        if (credentialsId == null) {
            throw new IllegalStateException(com.microsoft.azure.util.Messages.Azure_Authentication_Missing(
                    getDescriptor().getDisplayName()));
        }
        // Fail early with a clear message if the credential is missing; it is looked up again for each token
        IdTokenClientAssertion.lookup(credentialsId);
        return IdTokenClientAssertion.buildTokenCredential(
                clientId, tenant, authorityHost, credentialsId, HttpClientRetriever.get());
    }

    @Override
    public void checkCanBeUsedBy(@NonNull AzureCredentials credentials) {
        if (!isStoredAtJenkinsRoot(credentials)) {
            throw new IllegalStateException(Messages.IdTokenAuthentication_GlobalOnly());
        }
    }

    /**
     * Whether these exact credentials are stored in the global credentials of the Jenkins root.
     */
    private static boolean isStoredAtJenkinsRoot(AzureCredentials azureCredentials) {
        for (List<Credentials> credentials : SystemCredentialsProvider.getInstance()
                .getDomainCredentialsMap()
                .values()) {
            for (Credentials c : credentials) {
                if (c == azureCredentials) {
                    return true;
                }
            }
        }
        return false;
    }

    @Extension(ordinal = 0)
    @Symbol("idToken")
    public static class DescriptorImpl extends ServicePrincipalAuthenticationDescriptor {
        @NonNull
        @Override
        public String getDisplayName() {
            return Messages.IdTokenAuthentication_DisplayName();
        }

        @POST
        public ListBoxModel doFillCredentialsIdItems(@AncestorInPath Item owner, @QueryParameter String credentialsId) {
            StandardListBoxModel model = new StandardListBoxModel();
            model.add(Messages.IdTokenAuthentication_Select(), "");
            Jenkins jenkins = Jenkins.get();
            if (owner != null
                    || !jenkins.hasPermission(CredentialsProvider.CREATE)
                            && !jenkins.hasPermission(CredentialsProvider.UPDATE)) {
                // The ID token is only looked up in the global credentials, and only used from there
                return model.includeCurrentValue(credentialsId);
            }
            return model.withAll(ServicePrincipalAuthentication.systemCredentials(StringCredentials.class))
                    .includeCurrentValue(credentialsId);
        }

        @POST
        public FormValidation doCheckCredentialsId(@AncestorInPath Item owner, @QueryParameter String credentialsId) {
            AccessControlled context = owner == null ? Jenkins.get() : owner;
            if (StringUtils.isBlank(credentialsId)
                    || !context.hasPermission(CredentialsProvider.CREATE)
                            && !context.hasPermission(CredentialsProvider.UPDATE)) {
                return FormValidation.ok();
            }
            if (owner != null) {
                return FormValidation.error(Messages.IdTokenAuthentication_GlobalOnly());
            }
            return FormValidation.ok();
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
            if (owner != null) {
                owner.checkPermission(Item.CONFIGURE);
                return FormValidation.error(Messages.IdTokenAuthentication_GlobalOnly());
            }
            return verify(
                    null,
                    new IdTokenAuthentication(credentialsId),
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
