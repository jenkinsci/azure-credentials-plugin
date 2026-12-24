package com.microsoft.azure.util.authentication;

import com.azure.core.http.HttpClient;
import com.azure.identity.ClientAssertionCredential;
import com.azure.identity.ClientAssertionCredentialBuilder;
import com.cloudbees.plugins.credentials.CredentialsMatchers;
import com.cloudbees.plugins.credentials.common.StandardCredentials;
import com.microsoft.azure.util.AzureCredentials;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.util.Secret;
import java.util.function.Supplier;
import org.apache.commons.lang3.StringUtils;
import org.jenkinsci.plugins.plaincredentials.StringCredentials;

/**
 * Supplies the client assertion for workload identity federation: a fresh ID token read from a secret text
 * credential in the global Jenkins credentials, such as an OpenID Connect id token from the OpenID Connect Provider
 * plugin.
 * <p>
 * The credential is looked up by ID every time an assertion is needed, because ID tokens are short-lived and the
 * credential may be replaced or removed while an Azure client built from it is still cached. Each time, the Azure
 * credentials that use it are checked not to have a broader scope than it, as a replacement may have a narrower one.
 */
final class IdTokenClientAssertion implements Supplier<String> {

    private final String credentialsId;

    @CheckForNull
    private final AzureCredentials azureCredentials;

    /**
     * @param credentialsId    the ID of the secret text credential that supplies the ID token
     * @param azureCredentials the Azure credentials that use the ID token, or {@code null} if none do yet, as when the
     *                         settings of a form are verified
     */
    IdTokenClientAssertion(String credentialsId, @CheckForNull AzureCredentials azureCredentials) {
        this.credentialsId = credentialsId;
        this.azureCredentials = azureCredentials;
    }

    @Override
    public String get() {
        String token = Secret.toString(idToken().getSecret());
        if (StringUtils.isBlank(token)) {
            throw new IllegalStateException(Messages.Azure_IdTokenCredentials_Empty(credentialsId));
        }
        return token.trim();
    }

    /**
     * Finds the secret text credential that supplies the ID token, and checks that the Azure credentials may use it.
     *
     * @throws IllegalStateException if there is no such credential, it is not a secret text credential, or the Azure
     *                               credentials have a broader scope
     */
    @NonNull
    StringCredentials idToken() {
        StringCredentials idToken = lookup(credentialsId);
        if (azureCredentials != null) {
            String problem = IdTokenAuthentication.scopeProblem(azureCredentials.getScope(), idToken);
            if (problem != null) {
                throw new IllegalStateException(problem);
            }
        }
        return idToken;
    }

    /**
     * Builds a credential that authenticates as the given application with an ID token as its client assertion.
     */
    ClientAssertionCredential buildTokenCredential(
            String clientId, String tenant, String authorityHost, HttpClient httpClient) {
        return new ClientAssertionCredentialBuilder()
                .authorityHost(authorityHost)
                .clientId(clientId)
                .tenantId(tenant)
                .clientAssertion(this)
                .httpClient(httpClient)
                .build();
    }

    /**
     * Finds the secret text credential with the given ID in the global Jenkins credentials.
     *
     * @throws IllegalStateException if there is no such credential, or it is not a secret text credential
     */
    @NonNull
    static StringCredentials lookup(String credentialsId) {
        StringCredentials credentials = CredentialsMatchers.firstOrNull(
                ServicePrincipalAuthentication.systemCredentials(StringCredentials.class),
                CredentialsMatchers.withId(credentialsId));
        if (credentials != null) {
            return credentials;
        }
        StandardCredentials other = CredentialsMatchers.firstOrNull(
                ServicePrincipalAuthentication.systemCredentials(StandardCredentials.class),
                CredentialsMatchers.withId(credentialsId));
        if (other != null) {
            throw new IllegalStateException(Messages.Azure_IdTokenCredentials_WrongType(credentialsId));
        }
        throw new IllegalStateException(Messages.Azure_IdTokenCredentials_NotFound(credentialsId));
    }
}
