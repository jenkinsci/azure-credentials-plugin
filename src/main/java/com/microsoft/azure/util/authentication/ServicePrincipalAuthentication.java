package com.microsoft.azure.util.authentication;

import com.azure.core.credential.TokenCredential;
import com.microsoft.azure.util.AzureCredentials;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.ExtensionPoint;
import hudson.model.Describable;
import java.io.Serial;
import java.io.Serializable;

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
     * @return the credential to authenticate Azure clients with
     * @throws IllegalStateException if a credential that the settings refer to is missing or cannot be used
     */
    @NonNull
    public abstract TokenCredential createTokenCredential(String clientId, String tenant, String authorityHost);

    /**
     * Checks that the given Azure credentials may authenticate this way where they are stored.
     * <p>
     * Called before {@link #createTokenCredential} for credentials that are in use. Allows everything by default.
     *
     * @param credentials the Azure credentials that use this authentication
     * @throws IllegalStateException if they may not
     */
    public void checkCanBeUsedBy(@NonNull AzureCredentials credentials) {}

    @Override
    public ServicePrincipalAuthenticationDescriptor getDescriptor() {
        return (ServicePrincipalAuthenticationDescriptor) Describable.super.getDescriptor();
    }
}
