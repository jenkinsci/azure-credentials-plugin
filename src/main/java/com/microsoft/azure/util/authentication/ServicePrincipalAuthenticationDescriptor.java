package com.microsoft.azure.util.authentication;

import com.microsoft.azure.util.AzureCredentials;
import hudson.model.Descriptor;
import hudson.model.Item;
import hudson.util.FormValidation;

/**
 * Describes a kind of {@link ServicePrincipalAuthentication}.
 * <p>
 * The <em>Verify Service Principal</em> button at the end of the Azure Service Principal form sends the shared settings
 * of the service principal along with the selected kind's own fields to the kind's {@code doVerifyConfiguration},
 * which tries them with {@link #verify}.
 */
public abstract class ServicePrincipalAuthenticationDescriptor extends Descriptor<ServicePrincipalAuthentication> {

    /**
     * Checks that Azure accepts a service principal that authenticates this way. Checks permissions first.
     *
     * @param owner the item whose credentials are being configured, or {@code null} for the Jenkins root
     * @param authentication how the service principal authenticates
     * @return whether Azure accepted it, or why not
     */
    protected static FormValidation verify(
            Item owner,
            ServicePrincipalAuthentication authentication,
            String subscriptionId,
            String clientId,
            String tenant,
            String azureEnvironmentName,
            String serviceManagementURL,
            String authenticationEndpoint,
            String resourceManagerEndpoint,
            String graphEndpoint) {
        return AzureCredentials.DescriptorImpl.verifyConfiguration(
                owner,
                authentication,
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
