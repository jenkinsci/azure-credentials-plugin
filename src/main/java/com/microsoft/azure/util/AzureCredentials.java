/*
 * Copyright (c) Microsoft Corporation. All rights reserved.
 * Licensed under the MIT License. See LICENSE file in the project root for license information.
 */
package com.microsoft.azure.util;

import com.azure.core.credential.TokenCredential;
import com.azure.core.management.AzureEnvironment;
import com.azure.core.management.profile.AzureProfile;
import com.azure.identity.ManagedIdentityCredentialBuilder;
import com.azure.resourcemanager.AzureResourceManager;
import com.azure.resourcemanager.resources.models.Subscription;
import com.azure.security.keyvault.secrets.SecretClient;
import com.azure.security.keyvault.secrets.SecretClientBuilder;
import com.cloudbees.plugins.credentials.CredentialsMatchers;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.domains.DomainCredentials;
import com.cloudbees.plugins.credentials.impl.BaseStandardCredentials;
import com.microsoft.azure.util.authentication.CertificateAuthentication;
import com.microsoft.azure.util.authentication.ClientSecretAuthentication;
import com.microsoft.azure.util.authentication.IdTokenAuthentication;
import com.microsoft.azure.util.authentication.ServicePrincipalAuthentication;
import com.microsoft.jenkins.credentials.AzureResourceManagerCache;
import com.microsoft.jenkins.credentials.BlobServiceClientCache;
import com.microsoft.jenkins.keyvault.SecretClientCache;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.model.Item;
import hudson.security.ACL;
import hudson.util.FormValidation;
import hudson.util.ListBoxModel;
import hudson.util.Secret;
import io.jenkins.plugins.azuresdk.HttpClientRetriever;
import java.io.ObjectStreamException;
import java.io.Serial;
import java.util.Collections;
import java.util.List;
import jenkins.model.Jenkins;
import org.apache.commons.lang3.StringUtils;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;

public class AzureCredentials extends AzureBaseCredentials {
    public static class ValidationException extends Exception {

        public ValidationException(String message) {
            super(message);
        }

        public ValidationException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    public static class ServicePrincipal implements java.io.Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private final Secret subscriptionId;
        private final Secret clientId;

        /**
         * How the service principal authenticates. Never {@code null} once constructed or loaded.
         */
        private ServicePrincipalAuthentication authentication;

        /**
         * The client secret, as saved by versions before {@link #authentication}. Converted in {@link #readResolve}.
         */
        private Secret clientSecret;

        /**
         * The ID of the certificate credentials, as saved by versions before {@link #authentication}. Converted in
         * {@link #readResolve}.
         */
        private String certificateId;

        /**
         * The ID of the ID token credentials, as saved by versions before {@link #authentication}. Converted in
         * {@link #readResolve}.
         */
        private String idTokenCredentialsId;

        private Secret oauth2TokenEndpoint; // keeping this for backwards compatibility
        private String serviceManagementURL;
        private Secret tenant;
        private String authenticationEndpoint;
        private String resourceManagerEndpoint;
        private String graphEndpoint;

        /**
         * Name of the Azure Environment.
         * <p>
         * Added in the migration to Azure SDK 1.3.0.
         */
        private String azureEnvironmentName;

        /**
         * Cache of the resolved azure environment.
         * <p>
         * This should be cleared whenever the {@link #azureEnvironmentName}, or any of the endpoint override
         * is updated.
         */
        private transient AzureEnvironment azureEnvironment;

        /**
         * After deserialization hook to upgrade legacy service principal data.
         * <p>
         * Configuration saved before the authentication could be chosen has a client secret, a certificate ID and an
         * ID token credentials ID side by side; it becomes the one that was used: the client secret if it is not
         * empty, else the certificate, else the ID token.
         * <p>
         * XStream serialization / deserialization used by Jenkins doesn't support objects with  readObject/writeObject
         * defined.
         */
        @Serial
        private Object readResolve() throws ObjectStreamException {
            if (authentication == null) {
                authentication = fromLegacy(clientSecret, certificateId, idTokenCredentialsId);
            }
            clientSecret = null;
            certificateId = null;
            idTokenCredentialsId = null;
            return this;
        }

        /**
         * Picks the authentication from the separate settings that older versions had, with their precedence: the
         * client secret if it is not empty, else the certificate, else the ID token, else an empty client secret.
         */
        private static ServicePrincipalAuthentication fromLegacy(
                Secret clientSecret, String certificateId, String idTokenCredentialsId) {
            if (clientSecret != null && StringUtils.isNotEmpty(clientSecret.getPlainText())) {
                return new ClientSecretAuthentication(clientSecret);
            }
            if (StringUtils.isNotBlank(certificateId)) {
                return new CertificateAuthentication(certificateId);
            }
            if (StringUtils.isNotBlank(idTokenCredentialsId)) {
                return new IdTokenAuthentication(idTokenCredentialsId);
            }
            return new ClientSecretAuthentication(clientSecret);
        }

        /**
         * How the service principal authenticates.
         *
         * @return the authentication, never {@code null}
         */
        @NonNull
        public ServicePrincipalAuthentication getAuthentication() {
            return authentication;
        }

        /**
         * Sets how the service principal authenticates. {@code null} means an empty client secret.
         */
        public void setAuthentication(@CheckForNull ServicePrincipalAuthentication authentication) {
            this.authentication = authentication != null ? authentication : new ClientSecretAuthentication(null);
            this.azureEnvironment = null;
        }

        public String getSubscriptionId() {
            if (subscriptionId == null) {
                return "";
            } else {
                return subscriptionId.getPlainText();
            }
        }

        public String getClientId() {
            if (clientId == null) {
                return "";
            } else {
                return clientId.getPlainText();
            }
        }

        /**
         * The client secret, if the service principal authenticates with one.
         *
         * @return the client secret, or an empty string if it authenticates another way
         */
        public String getClientSecret() {
            Secret secret = getClientSecretOrNull();
            return secret == null ? "" : secret.getPlainText();
        }

        @CheckForNull
        private Secret getClientSecretOrNull() {
            return authentication instanceof ClientSecretAuthentication c ? c.getSecret() : null;
        }

        /**
         * The ID of the certificate credentials, if the service principal authenticates with a certificate.
         *
         * @return the ID, or {@code null} if it authenticates another way
         */
        @CheckForNull
        public String getCertificateId() {
            return authentication instanceof CertificateAuthentication c ? c.getCredentialsId() : null;
        }

        /**
         * Selects the certificate to authenticate with, unless a client secret is set, which takes precedence.
         *
         * @deprecated use {@link #setAuthentication} with a {@link CertificateAuthentication}
         */
        @Deprecated
        public void setCertificateId(String certificateId) {
            setAuthentication(fromLegacy(getClientSecretOrNull(), certificateId, getIdTokenCredentialsId()));
        }

        /**
         * The ID of the secret text credentials that supply the ID token, if the service principal authenticates
         * with an ID token.
         *
         * @return the ID, or {@code null} if it authenticates another way
         */
        @CheckForNull
        public String getIdTokenCredentialsId() {
            return authentication instanceof IdTokenAuthentication c ? c.getCredentialsId() : null;
        }

        /**
         * Selects the ID token to authenticate with, unless a client secret or a certificate is set, which take
         * precedence.
         *
         * @deprecated use {@link #setAuthentication} with an {@link IdTokenAuthentication}
         */
        @Deprecated
        public void setIdTokenCredentialsId(String idTokenCredentialsId) {
            setAuthentication(fromLegacy(getClientSecretOrNull(), getCertificateId(), idTokenCredentialsId));
        }

        public String getTenant() {
            if (tenant == null || StringUtils.isBlank(tenant.getPlainText())) {
                if (oauth2TokenEndpoint != null) {
                    return ServicePrincipal.getTenantFromTokenEndpoint(oauth2TokenEndpoint.getPlainText());
                } else {
                    return ServicePrincipal.getTenantFromTokenEndpoint("");
                }
            } else {
                return tenant.getPlainText();
            }
        }

        public String getAzureEnvironmentName() {
            return azureEnvironmentName;
        }

        /**
         * The endpoints of the selected Azure environment, with the overrides applied if the authentication
         * {@linkplain ServicePrincipalAuthentication#usesEndpointOverrides() uses them}.
         */
        public AzureEnvironment getAzureEnvironment() {
            if (azureEnvironment != null) {
                return azureEnvironment;
            }

            String envName = getAzureEnvironmentName();
            azureEnvironment = AzureEnvUtil.resolveAzureEnv(envName);
            if (!authentication.usesEndpointOverrides()) {
                return azureEnvironment;
            }

            AzureEnvUtil.resolveOverride(azureEnvironment, AzureEnvironment.Endpoint.MANAGEMENT, serviceManagementURL);
            AzureEnvUtil.resolveOverride(
                    azureEnvironment, AzureEnvironment.Endpoint.ACTIVE_DIRECTORY, authenticationEndpoint);
            AzureEnvUtil.resolveOverride(
                    azureEnvironment, AzureEnvironment.Endpoint.RESOURCE_MANAGER, resourceManagerEndpoint);
            AzureEnvUtil.resolveOverride(azureEnvironment, AzureEnvironment.Endpoint.GRAPH, graphEndpoint);
            return azureEnvironment;
        }

        /**
         * @deprecated Use {@link #getManagementEndpoint()}
         */
        @Deprecated
        public String getServiceManagementURL() {
            return getManagementEndpoint();
        }

        public String getManagementEndpoint() {
            AzureEnvironment env = getAzureEnvironment();
            return env.getManagementEndpoint();
        }

        /**
         * @deprecated Use {@link #getActiveDirectoryEndpoint()}.
         */
        @Deprecated
        public String getAuthenticationEndpoint() {
            return getActiveDirectoryEndpoint();
        }

        public String getActiveDirectoryEndpoint() {
            AzureEnvironment env = getAzureEnvironment();
            return env.getActiveDirectoryEndpoint();
        }

        public String getResourceManagerEndpoint() {
            AzureEnvironment env = getAzureEnvironment();
            return env.getResourceManagerEndpoint();
        }

        public String getGraphEndpoint() {
            AzureEnvironment env = getAzureEnvironment();
            return env.getGraphEndpoint();
        }

        /**
         * For backward compatibility.
         *
         * @deprecated use tenant related methods instead
         */
        @Deprecated
        void setOauth2TokenEndpoint(String oauth2TokenEndpoint) {
            this.oauth2TokenEndpoint = null;
            if (StringUtils.isNotBlank(oauth2TokenEndpoint)) {
                this.tenant = Secret.fromString(ServicePrincipal.getTenantFromTokenEndpoint(oauth2TokenEndpoint));
            }
        }

        void setTenant(String tenant) {
            this.tenant = Secret.fromString(tenant);
            if (StringUtils.isNotBlank(this.tenant.getPlainText())) {
                this.oauth2TokenEndpoint = null;
            }
        }

        void setManagementEndpoint(String managementEndpoint) {
            this.serviceManagementURL = StringUtils.trimToNull(managementEndpoint);
            this.azureEnvironment = null;
        }

        void setActiveDirectoryEndpoint(String activeDirectoryEndpoint) {
            this.authenticationEndpoint = StringUtils.trimToNull(activeDirectoryEndpoint);
            this.azureEnvironment = null;
        }

        void setResourceManagerEndpoint(String resourceManagerEndpoint) {
            this.resourceManagerEndpoint = StringUtils.trimToNull(resourceManagerEndpoint);
            this.azureEnvironment = null;
        }

        void setGraphEndpoint(String graphEndpoint) {
            this.graphEndpoint = StringUtils.trimToNull(graphEndpoint);
            this.azureEnvironment = null;
        }

        void setAzureEnvironmentName(String azureEnvironmentName) {
            this.azureEnvironmentName = azureEnvironmentName;
            this.azureEnvironment = null;
        }

        /**
         * A service principal that authenticates with a client secret.
         */
        public ServicePrincipal(String subscriptionId, String clientId, Secret clientSecret) {
            this.subscriptionId = Secret.fromString(subscriptionId);
            this.clientId = Secret.fromString(clientId);
            this.authentication = new ClientSecretAuthentication(clientSecret);
            this.tenant = Secret.fromString("");
        }

        @Deprecated
        public ServicePrincipal(String subscriptionId, String clientId, String clientSecret) {
            this(subscriptionId, clientId, Secret.fromString(clientSecret));
        }

        /**
         * @deprecated leave for backward compatibility.
         */
        @Deprecated
        public ServicePrincipal(
                String subscriptionId,
                String clientId,
                String clientSecret,
                String oauth2TokenEndpoint,
                String serviceManagementURL,
                String authenticationEndpoint,
                String resourceManagerEndpoint,
                String graphEndpoint) {
            this.subscriptionId = Secret.fromString(subscriptionId);
            this.clientId = Secret.fromString(clientId);
            this.authentication = new ClientSecretAuthentication(Secret.fromString(clientSecret));
            this.tenant = Secret.fromString(ServicePrincipal.getTenantFromTokenEndpoint(oauth2TokenEndpoint));
            this.serviceManagementURL = StringUtils.trimToNull(serviceManagementURL);
            this.authenticationEndpoint = StringUtils.trimToNull(authenticationEndpoint);
            this.resourceManagerEndpoint = StringUtils.trimToNull(resourceManagerEndpoint);
            this.graphEndpoint = StringUtils.trimToNull(graphEndpoint);
        }

        public ServicePrincipal() {
            this.subscriptionId = Secret.fromString("");
            this.clientId = Secret.fromString("");
            this.authentication = new ClientSecretAuthentication(null);
            this.tenant = Secret.fromString("");
        }

        /**
         * Whether the subscription ID, client ID, tenant or client secret is blank. Service principals that
         * authenticate without a client secret count as blank.
         */
        public boolean isBlank() {
            return StringUtils.isBlank(subscriptionId.getPlainText())
                    || StringUtils.isBlank(clientId.getPlainText())
                    || StringUtils.isBlank(getTenant())
                    || StringUtils.isBlank(getClientSecret());
        }

        /**
         * Creates the credential that Azure clients authenticate with, according to {@link #getAuthentication()}.
         *
         * @param credentials the Azure credentials that these settings belong to, or {@code null} if none do yet, as
         *                    when the settings of a form are verified
         * @throws IllegalStateException if a credential that the authentication refers to is missing or unusable
         */
        @NonNull
        public TokenCredential createTokenCredential(@CheckForNull AzureCredentials credentials) {
            return authentication.createTokenCredential(
                    getClientId(), getTenant(), getAzureEnvironment().getActiveDirectoryEndpoint(), credentials);
        }

        /**
         * Like {@link #createTokenCredential}, but looks up the credentials that the authentication refers to only in
         * the credentials stored in Jenkins.
         *
         * @param credentials the Azure credentials that these settings belong to
         * @throws IllegalStateException if a credential that the authentication refers to is missing or unusable
         */
        @NonNull
        public TokenCredential createSystemTokenCredential(@NonNull AzureCredentials credentials) {
            return authentication.createSystemTokenCredential(
                    getClientId(), getTenant(), getAzureEnvironment().getActiveDirectoryEndpoint(), credentials);
        }

        public boolean validate() throws ValidationException {
            if (StringUtils.isBlank(subscriptionId.getPlainText())) {
                throw new ValidationException(Messages.Azure_SubscriptionID_Missing());
            }
            if (StringUtils.isBlank(clientId.getPlainText())) {
                throw new ValidationException(Messages.Azure_ClientID_Missing());
            }
            if (!authentication.isConfigured()) {
                throw new ValidationException(Messages.Azure_Authentication_Missing(
                        authentication.getDescriptor().getDisplayName()));
            }
            if (StringUtils.isBlank(getTenant())) {
                throw new ValidationException(Messages.Azure_OAuthToken_Malformed());
            }

            try {
                final String credentialSubscriptionId = getSubscriptionId();

                AzureProfile profile = new AzureProfile(getAzureEnvironment());
                TokenCredential credential = createTokenCredential(null);

                AzureResourceManager azure = AzureResourceManager.configure()
                        .withHttpClient(HttpClientRetriever.get())
                        .authenticate(credential, profile)
                        .withSubscription(subscriptionId.getPlainText());

                for (Subscription subscription : azure.subscriptions().list()) {
                    if (subscription.subscriptionId().equalsIgnoreCase(credentialSubscriptionId)) {
                        return true;
                    }
                }
            } catch (RuntimeException e) {
                throw new ValidationException(Messages.Azure_CantValidate() + ": " + e.getMessage(), e);
            }
            throw new ValidationException(Messages.Azure_Invalid_SubscriptionId());
        }

        private static final int TOKEN_ENDPOINT_URL_ENDPOINT_POSTION = 3;

        private static String getTenantFromTokenEndpoint(String oauth2TokenEndpoint) {
            if (!oauth2TokenEndpoint.matches("https{0,1}://[a-zA-Z0-9.]*/[a-z0-9\\-]*/?.*$")) {
                return "";
            } else {
                String[] parts = oauth2TokenEndpoint.split("/");
                if (parts.length < TOKEN_ENDPOINT_URL_ENDPOINT_POSTION + 1) {
                    return "";
                } else {
                    return parts[TOKEN_ENDPOINT_URL_ENDPOINT_POSTION];
                }
            }
        }
    }

    private final ServicePrincipal data;

    @Deprecated
    public AzureCredentials(
            CredentialsScope scope,
            String id,
            String description,
            String subscriptionId,
            String clientId,
            String clientSecret) {
        super(scope, id, description);
        data = new ServicePrincipal(subscriptionId, clientId, Secret.fromString(clientSecret));
    }

    /**
     * Azure credentials that authenticate with an empty client secret until {@link #setAuthentication} is called.
     */
    @DataBoundConstructor
    public AzureCredentials(
            CredentialsScope scope, String id, String description, String subscriptionId, String clientId) {
        this(scope, id, description, subscriptionId, clientId, (Secret) null);
    }

    /**
     * Azure credentials that authenticate with a client secret.
     */
    public AzureCredentials(
            CredentialsScope scope,
            String id,
            String description,
            String subscriptionId,
            String clientId,
            Secret clientSecret) {
        super(scope, id, description);
        data = new ServicePrincipal(subscriptionId, clientId, clientSecret);
        SecretClientCache.invalidateCache();
        AzureResourceManagerCache.invalidateCache();
        BlobServiceClientCache.invalidateCache();
    }

    /**
     * @deprecated Leave for backward compatibility.
     */
    @Deprecated
    public AzureCredentials(
            CredentialsScope scope,
            String id,
            String description,
            String subscriptionId,
            String clientId,
            String clientSecret,
            String oauth2TokenEndpoint,
            String serviceManagementURL,
            String authenticationEndpoint,
            String resourceManagerEndpoint,
            String graphEndpoint) {
        super(scope, id, description);
        data = new ServicePrincipal(subscriptionId, clientId, Secret.fromString(clientSecret));
        data.setTenant(ServicePrincipal.getTenantFromTokenEndpoint(oauth2TokenEndpoint));
        data.setManagementEndpoint(serviceManagementURL);
        data.setActiveDirectoryEndpoint(authenticationEndpoint);
        data.setResourceManagerEndpoint(resourceManagerEndpoint);
        data.setGraphEndpoint(graphEndpoint);
    }

    @Deprecated
    public static AzureCredentials.ServicePrincipal getServicePrincipal(String credentialsId) {
        AzureCredentials creds = CredentialsMatchers.firstOrNull(
                CredentialsProvider.lookupCredentials(
                        AzureCredentials.class, Jenkins.getInstance(), ACL.SYSTEM, Collections.emptyList()),
                CredentialsMatchers.withId(credentialsId));
        if (creds == null) {
            return new AzureCredentials.ServicePrincipal();
        }
        return creds.data;
    }

    public static SecretClient createKeyVaultClient(TokenCredential credential, String keyVaultUrl) {
        return new SecretClientBuilder()
                .vaultUrl(keyVaultUrl)
                .credential(credential)
                .httpClient(HttpClientRetriever.get())
                .buildClient();
    }

    /**
     * Only checks the system provider for credentials.
     * Use if you need to bypass other providers, e.g. in a credential provider.
     */
    public static TokenCredential getSystemCredentialById(String credentialID) {
        if (StringUtils.isEmpty(credentialID)) {
            return null;
        }
        SystemCredentialsProvider systemCredentialsProvider = SystemCredentialsProvider.getInstance();
        List<AzureImdsCredentials> azureImdsCredentials = DomainCredentials.getCredentials(
                systemCredentialsProvider.getDomainCredentialsMap(),
                AzureImdsCredentials.class,
                Collections.emptyList(),
                CredentialsMatchers.withId(credentialID));

        if (!azureImdsCredentials.isEmpty()) {
            AzureImdsCredentials azureIdmsCredential = azureImdsCredentials.get(0);
            ManagedIdentityCredentialBuilder credentialBuilder = new ManagedIdentityCredentialBuilder();

            if (azureIdmsCredential.getClientId() != null) {
                credentialBuilder.clientId(azureIdmsCredential.getClientId());
            }

            return credentialBuilder.build();
        }

        List<AzureCredentials> azureCredentials = DomainCredentials.getCredentials(
                systemCredentialsProvider.getDomainCredentialsMap(),
                AzureCredentials.class,
                Collections.emptyList(),
                CredentialsMatchers.withId(credentialID));

        TokenCredential credential = null;
        if (!azureCredentials.isEmpty()) {
            AzureCredentials azureCredential = azureCredentials.get(0);
            azureCredential.getAuthentication().checkCanBeUsedBy(azureCredential);
            credential = azureCredential.data.createSystemTokenCredential(azureCredential);
        }

        if (credential == null) {
            throw new RuntimeException(
                    String.format("Credential: %s was not found for supported credentials " + "type.", credentialID));
        }
        return credential;
    }

    public static TokenCredential getTokenCredential(AzureBaseCredentials credentials) {
        if (credentials instanceof AzureCredentials azureCredentials) {
            ServicePrincipalAuthentication authentication = azureCredentials.getAuthentication();
            authentication.checkCanBeUsedBy(azureCredentials);
            return azureCredentials.data.createTokenCredential(azureCredentials);
        }

        if (credentials instanceof AzureImdsCredentials idmsCredentials) {
            ManagedIdentityCredentialBuilder credentialBuilder =
                    new ManagedIdentityCredentialBuilder().httpClient(HttpClientRetriever.get());

            if (idmsCredentials.getClientId() != null) {
                credentialBuilder.clientId(idmsCredentials.getClientId());
            }

            return credentialBuilder.build();
        }
        throw new RuntimeException(String.format("Unsupported credential: %s", credentials.getId()));
    }

    public static TokenCredential getCredentialById(Item owner, String credentialId) {
        return getTokenCredential(AzureCredentialUtil.getCredential(owner, credentialId));
    }

    @Override
    public String getSubscriptionId() {
        return data.subscriptionId.getPlainText();
    }

    public String getClientId() {
        return data.clientId.getPlainText();
    }

    /**
     * How these credentials authenticate.
     *
     * @return the authentication, never {@code null}
     */
    @NonNull
    public ServicePrincipalAuthentication getAuthentication() {
        return data.getAuthentication();
    }

    /**
     * Sets how these credentials authenticate: with a {@link ClientSecretAuthentication client secret}, a
     * {@link CertificateAuthentication certificate} or an {@link IdTokenAuthentication ID token}.
     * {@code null} means an empty client secret.
     */
    @DataBoundSetter
    public void setAuthentication(@CheckForNull ServicePrincipalAuthentication authentication) {
        this.data.setAuthentication(authentication);
    }

    /**
     * The client secret, if these credentials authenticate with one.
     *
     * @return the client secret, or an empty secret if they authenticate another way
     */
    @NonNull
    public Secret getClientSecret() {
        Secret secret = data.getClientSecretOrNull();
        return secret != null ? secret : Secret.fromString("");
    }

    /**
     * The client secret, if these credentials authenticate with one.
     *
     * @return the client secret, or an empty string if they authenticate another way
     */
    public String getPlainClientSecret() {
        return data.getClientSecret();
    }

    /**
     * Selects the certificate to authenticate with, unless a client secret is set, which takes precedence.
     *
     * @deprecated use {@link #setAuthentication} with a {@link CertificateAuthentication}
     */
    @Deprecated
    public void setCertificateId(String certificateId) {
        this.data.setCertificateId(certificateId);
    }

    /**
     * The ID of the certificate credentials, if these credentials authenticate with a certificate.
     *
     * @return the ID, or {@code null} if they authenticate another way
     */
    @CheckForNull
    public String getCertificateId() {
        return data.getCertificateId();
    }

    /**
     * Selects the secret text credential, such as an OpenID Connect id token, whose secret is used as the client
     * assertion for workload identity federation, unless a client secret or a certificate is set, which take
     * precedence.
     *
     * @deprecated use {@link #setAuthentication} with an {@link IdTokenAuthentication}
     */
    @Deprecated
    public void setIdTokenCredentialsId(String idTokenCredentialsId) {
        this.data.setIdTokenCredentialsId(idTokenCredentialsId);
    }

    /**
     * The ID of the secret text credentials that supply the ID token, if these credentials authenticate with an ID
     * token.
     *
     * @return the ID, or {@code null} if they authenticate another way
     */
    @CheckForNull
    public String getIdTokenCredentialsId() {
        return data.getIdTokenCredentialsId();
    }

    public String getTenant() {
        return data.getTenant();
    }

    @DataBoundSetter
    public void setTenant(String tenant) {
        this.data.setTenant(tenant);
    }

    /**
     * For backward compatibility.
     *
     * @deprecated use tenant related methods instead.
     */
    @Deprecated
    public String getOauth2TokenEndpoint() {
        return "https://login.windows.net/" + data.getTenant();
    }

    /**
     * Set the Oauth2 token endpoint for backward compatibility only.
     *
     * @param oauth2TokenEndpoint the endpoint value in the form "https://login.windows.net/&lt;TenantId&gt;"
     * @deprecated use tenant related methods instead.
     */
    @DataBoundSetter
    @Deprecated
    public void setOauth2TokenEndpoint(String oauth2TokenEndpoint) {
        this.data.setOauth2TokenEndpoint(oauth2TokenEndpoint);
    }

    /**
     * typo.
     */
    @Deprecated
    public String getAzureEnvionmentName() {
        return data.getAzureEnvironmentName();
    }

    @Override
    public String getAzureEnvironmentName() {
        return data.getAzureEnvironmentName();
    }

    @DataBoundSetter
    public void setAzureEnvironmentName(String azureEnvironmentName) {
        this.data.setAzureEnvironmentName(azureEnvironmentName);
    }

    /**
     * @deprecated use {@link #getManagementEndpoint()}.
     */
    @Deprecated
    public String getServiceManagementURL() {
        return getManagementEndpoint();
    }

    @Override
    public String getManagementEndpoint() {
        return data.serviceManagementURL;
    }

    /**
     * @deprecated use {@link #setManagementEndpoint(String)}.
     */
    @DataBoundSetter
    @Deprecated
    public void setServiceManagementURL(String serviceManagementURL) {
        setManagementEndpoint(serviceManagementURL);
    }

    @DataBoundSetter
    public void setManagementEndpoint(String managementEndpoint) {
        this.data.setManagementEndpoint(managementEndpoint);
    }

    /**
     * @deprecated use {@link #getActiveDirectoryEndpoint()}.
     */
    @Deprecated
    public String getAuthenticationEndpoint() {
        return getActiveDirectoryEndpoint();
    }

    @Override
    public String getActiveDirectoryEndpoint() {
        return data.authenticationEndpoint;
    }

    /**
     * @deprecated use {@link #setActiveDirectoryEndpoint(String)}.
     */
    @DataBoundSetter
    @Deprecated
    public void setAuthenticationEndpoint(String authenticationEndpoint) {
        setActiveDirectoryEndpoint(authenticationEndpoint);
    }

    @DataBoundSetter
    public void setActiveDirectoryEndpoint(String activeDirectoryEndpoint) {
        this.data.setActiveDirectoryEndpoint(activeDirectoryEndpoint);
    }

    @Override
    public String getResourceManagerEndpoint() {
        return data.resourceManagerEndpoint;
    }

    @DataBoundSetter
    public void setResourceManagerEndpoint(String resourceManagerEndpoint) {
        this.data.setResourceManagerEndpoint(resourceManagerEndpoint);
    }

    @Override
    public AzureEnvironment getAzureEnvironment() {
        return data.getAzureEnvironment();
    }

    @Override
    public String getGraphEndpoint() {
        return data.graphEndpoint;
    }

    @DataBoundSetter
    public void setGraphEndpoint(String graphEndpoint) {
        this.data.setGraphEndpoint(graphEndpoint);
    }

    @Extension
    public static class DescriptorImpl extends BaseStandardCredentials.BaseStandardCredentialsDescriptor {
        public DescriptorImpl() {
            super();
            load();
        }

        @Override
        @NonNull
        public String getDisplayName() {
            return "Azure Service Principal";
        }

        /**
         * The authentication that new credentials start with in the form: a client secret.
         */
        public ServicePrincipalAuthentication getDefaultAuthentication() {
            return new ClientSecretAuthentication(null);
        }

        /**
         * Checks that Azure accepts a service principal with the given settings, for the <em>Verify Service
         * Principal</em> button of each kind of {@link ServicePrincipalAuthentication}. Checks permissions first.
         *
         * @param owner the item whose credentials are being configured, or {@code null} for the Jenkins root
         * @param authentication how the service principal authenticates
         * @return whether Azure accepted it, or why not
         */
        public static FormValidation verifyConfiguration(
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
            if (owner == null) {
                Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            } else {
                owner.checkPermission(Item.CONFIGURE);
            }

            AzureCredentials.ServicePrincipal servicePrincipal =
                    new AzureCredentials.ServicePrincipal(subscriptionId, clientId, (Secret) null);
            servicePrincipal.setAuthentication(authentication);
            servicePrincipal.setTenant(tenant);
            servicePrincipal.setAzureEnvironmentName(azureEnvironmentName);
            servicePrincipal.setManagementEndpoint(serviceManagementURL);
            servicePrincipal.setActiveDirectoryEndpoint(authenticationEndpoint);
            servicePrincipal.setResourceManagerEndpoint(resourceManagerEndpoint);
            servicePrincipal.setGraphEndpoint(graphEndpoint);
            try {
                servicePrincipal.validate();
            } catch (ValidationException e) {
                return FormValidation.error(e, e.getMessage());
            }

            return FormValidation.ok(Messages.Azure_Config_Success());
        }

        public ListBoxModel doFillAzureEnvironmentNameItems() {
            ListBoxModel model = new ListBoxModel();
            model.add(AzureEnvUtil.Constants.ENV_AZURE);
            model.add(AzureEnvUtil.Constants.ENV_AZURE_CHINA);
            model.add(AzureEnvUtil.Constants.ENV_AZURE_US_GOVERNMENT);
            return model;
        }
    }
}
