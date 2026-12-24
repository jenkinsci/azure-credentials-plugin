package com.microsoft.azure.util.authentication;

import com.azure.core.credential.TokenCredential;
import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsMatchers;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.common.StandardListBoxModel;
import com.microsoft.azure.util.AzureCredentials;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.RelativePath;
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
 * the Jenkins root. Nor may the Azure credentials have a broader scope than the ID token: Azure credentials with the
 * global scope, which builds can use, need an ID token with the global scope.
 * <p>
 * The endpoint overrides of the Azure credentials do not apply: the ID token is only sent to the Microsoft Entra ID
 * endpoint of the selected Azure environment.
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
    public TokenCredential createTokenCredential(
            String clientId, String tenant, String authorityHost, @CheckForNull AzureCredentials credentials) {
        if (credentialsId == null) {
            throw new IllegalStateException(com.microsoft.azure.util.Messages.Azure_Authentication_Missing(
                    getDescriptor().getDisplayName()));
        }
        if (credentials != null && !isStoredAtJenkinsRoot(credentials)) {
            throw new IllegalStateException(Messages.IdTokenAuthentication_GlobalOnly());
        }
        IdTokenClientAssertion assertion = new IdTokenClientAssertion(credentialsId, credentials);
        // Fail early with a clear message if the credential is missing or out of scope; it is looked up again for
        // each token
        assertion.idToken();
        return assertion.buildTokenCredential(clientId, tenant, authorityHost, HttpClientRetriever.get());
    }

    @Override
    public boolean usesEndpointOverrides() {
        return false;
    }

    /**
     * Why Azure credentials with the given scope may not use the ID token, or {@code null} if they may: their scope
     * may not be broader than the ID token's.
     */
    @CheckForNull
    static String scopeProblem(@CheckForNull CredentialsScope scope, @NonNull StringCredentials idToken) {
        if (scope != CredentialsScope.SYSTEM && idToken.getScope() == CredentialsScope.SYSTEM) {
            return Messages.IdTokenAuthentication_BroaderScope(idToken.getId());
        }
        return null;
    }

    /**
     * Why Azure credentials with the scope chosen in the form may not use the ID token, or {@code null} if they may or
     * the form has no scope or no such ID token.
     */
    @CheckForNull
    private static String scopeProblem(@CheckForNull String scope, @CheckForNull String credentialsId) {
        if (StringUtils.isBlank(scope) || StringUtils.isBlank(credentialsId)) {
            return null;
        }
        CredentialsScope azureScope;
        try {
            azureScope = CredentialsScope.valueOf(scope);
        } catch (IllegalArgumentException e) {
            return null;
        }
        StringCredentials idToken = CredentialsMatchers.firstOrNull(
                ServicePrincipalAuthentication.systemCredentials(StringCredentials.class),
                CredentialsMatchers.withId(credentialsId));
        return idToken == null ? null : scopeProblem(azureScope, idToken);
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
                    || !jenkins.hasPermission(CredentialsProvider.VIEW)
                    || !jenkins.hasPermission(CredentialsProvider.CREATE)
                            && !jenkins.hasPermission(CredentialsProvider.UPDATE)) {
                // The ID token is only looked up in the global credentials, and only used from there
                return model.includeCurrentValue(credentialsId);
            }
            return model.withAll(ServicePrincipalAuthentication.systemCredentials(StringCredentials.class))
                    .includeCurrentValue(credentialsId);
        }

        @POST
        public FormValidation doCheckCredentialsId(
                @AncestorInPath Item owner,
                @QueryParameter String credentialsId,
                @RelativePath("..") @QueryParameter String scope) {
            AccessControlled context = owner == null ? Jenkins.get() : owner;
            if (StringUtils.isBlank(credentialsId)
                    || !context.hasPermission(CredentialsProvider.CREATE)
                            && !context.hasPermission(CredentialsProvider.UPDATE)) {
                return FormValidation.ok();
            }
            if (owner != null) {
                return FormValidation.error(Messages.IdTokenAuthentication_GlobalOnly());
            }
            if (!Jenkins.get().hasPermission(CredentialsProvider.VIEW)) {
                return FormValidation.ok();
            }
            String problem = scopeProblem(scope, credentialsId);
            return problem == null ? FormValidation.ok() : FormValidation.error(problem);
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
                @QueryParameter String credentialsId,
                @QueryParameter String scope) {
            if (owner != null) {
                owner.checkPermission(Item.CONFIGURE);
                return FormValidation.error(Messages.IdTokenAuthentication_GlobalOnly());
            }
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            String problem = scopeProblem(scope, credentialsId);
            if (problem != null) {
                return FormValidation.error(problem);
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
