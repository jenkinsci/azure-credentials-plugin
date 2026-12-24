package com.microsoft.azure.util.authentication;

import com.azure.core.credential.TokenCredential;
import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsMatchers;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.domains.DomainCredentials;
import com.microsoft.azure.util.AzureCredentials;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.ExtensionPoint;
import hudson.model.Describable;
import java.io.Serial;
import java.io.Serializable;
import java.util.Collections;
import java.util.List;

/**
 * How an Azure Service Principal ({@link AzureCredentials}) proves its identity to Microsoft Entra ID: with a client
 * secret, a certificate, or an ID token (workload identity federation).
 * <p>
 * Each kind holds only its own settings and creates the {@link TokenCredential} that Azure clients authenticate with.
 * Other plugins can add kinds by extending this class and its {@link ServicePrincipalAuthenticationDescriptor}.
 */
public abstract class ServicePrincipalAuthentication
        implements Describable<ServicePrincipalAuthentication>, ExtensionPoint, Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    /**
     * Whether every setting this kind needs is filled in.
     *
     * @return {@code false} if, for example, no secret or no credential is selected
     */
    public abstract boolean isConfigured();

    /**
     * Creates the credential that gets access tokens for the given application.
     *
     * @param clientId      the application (client) ID
     * @param tenant        the directory (tenant) ID
     * @param authorityHost the Microsoft Entra ID endpoint, such as {@code https://login.microsoftonline.com/}
     * @param credentials   the Azure credentials that the credential is for, or {@code null} if it is for none yet, as
     *                      when the settings of a form are verified
     * @return the credential to authenticate Azure clients with
     * @throws IllegalStateException if a credential that the settings refer to is missing or cannot be used
     */
    @NonNull
    public abstract TokenCredential createTokenCredential(
            String clientId, String tenant, String authorityHost, @CheckForNull AzureCredentials credentials);

    /**
     * Like {@link #createTokenCredential}, but looks up any credential that the settings refer to only in the
     * credentials stored in Jenkins, without asking other credentials providers. Used by
     * {@link AzureCredentials#getSystemCredentialById}, which credentials providers such as Azure Key Vault call.
     * The same as {@link #createTokenCredential} by default.
     *
     * @param clientId      the application (client) ID
     * @param tenant        the directory (tenant) ID
     * @param authorityHost the Microsoft Entra ID endpoint, such as {@code https://login.microsoftonline.com/}
     * @param credentials   the Azure credentials that the credential is for
     * @return the credential to authenticate Azure clients with
     * @throws IllegalStateException if a credential that the settings refer to is missing or cannot be used
     */
    @NonNull
    public TokenCredential createSystemTokenCredential(
            String clientId, String tenant, String authorityHost, @NonNull AzureCredentials credentials) {
        return createTokenCredential(clientId, tenant, authorityHost, credentials);
    }

    /**
     * Checks that the given Azure credentials may authenticate this way where they are stored.
     * <p>
     * Called before {@link #createTokenCredential} for credentials that are in use. Allows everything by default.
     *
     * @param credentials the Azure credentials that use this authentication
     * @throws IllegalStateException if they may not
     */
    public void checkCanBeUsedBy(@NonNull AzureCredentials credentials) {}

    /**
     * Whether the endpoint overrides in the advanced settings of the Azure credentials apply when authenticating this
     * way. If not, the endpoints of the selected Azure environment are used as they are.
     *
     * @return {@code true} by default
     */
    public boolean usesEndpointOverrides() {
        return true;
    }

    /**
     * The credentials of the given type stored in the global credentials of the Jenkins root, in every domain.
     * Other credentials providers are not asked.
     */
    static <C extends Credentials> List<C> systemCredentials(Class<C> type) {
        return DomainCredentials.getCredentials(
                SystemCredentialsProvider.getInstance().getDomainCredentialsMap(),
                type,
                Collections.emptyList(),
                CredentialsMatchers.always());
    }

    @Override
    public ServicePrincipalAuthenticationDescriptor getDescriptor() {
        return (ServicePrincipalAuthenticationDescriptor) Describable.super.getDescriptor();
    }
}
