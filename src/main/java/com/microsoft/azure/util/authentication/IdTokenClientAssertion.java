package com.microsoft.azure.util.authentication;

import com.azure.core.http.HttpClient;
import com.azure.identity.ClientAssertionCredential;
import com.azure.identity.ClientAssertionCredentialBuilder;
import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsMatchers;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.common.StandardCredentials;
import com.cloudbees.plugins.credentials.domains.DomainCredentials;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.util.Secret;
import java.util.Collections;
import java.util.List;
import java.util.function.Supplier;
import org.apache.commons.lang3.StringUtils;
import org.jenkinsci.plugins.plaincredentials.StringCredentials;

/**
 * Supplies the client assertion for workload identity federation: a fresh ID token read from a secret text
 * credential in the global Jenkins credentials, such as an OpenID Connect id token from the OpenID Connect Provider
 * plugin.
 * <p>
 * The credential is looked up by ID every time an assertion is needed, because ID tokens are short-lived and the
 * credential may be replaced or removed while an Azure client built from it is still cached.
 */
final class IdTokenClientAssertion implements Supplier<String> {

    private final String credentialsId;

    IdTokenClientAssertion(String credentialsId) {
        this.credentialsId = credentialsId;
    }

    @Override
    public String get() {
        String token = Secret.toString(lookup(credentialsId).getSecret());
        if (StringUtils.isBlank(token)) {
            throw new IllegalStateException(Messages.Azure_IdTokenCredentials_Empty(credentialsId));
        }
        return token.trim();
    }

    /**
     * Builds a credential that authenticates as the given application with an ID token as its client assertion.
     */
    static ClientAssertionCredential buildTokenCredential(
            String clientId, String tenant, String authorityHost, String credentialsId, HttpClient httpClient) {
        return new ClientAssertionCredentialBuilder()
                .authorityHost(authorityHost)
                .clientId(clientId)
                .tenantId(tenant)
                .clientAssertion(new IdTokenClientAssertion(credentialsId))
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
                systemCredentials(StringCredentials.class), CredentialsMatchers.withId(credentialsId));
        if (credentials != null) {
            return credentials;
        }
        StandardCredentials other = CredentialsMatchers.firstOrNull(
                systemCredentials(StandardCredentials.class), CredentialsMatchers.withId(credentialsId));
        if (other != null) {
            throw new IllegalStateException(Messages.Azure_IdTokenCredentials_WrongType(credentialsId));
        }
        throw new IllegalStateException(Messages.Azure_IdTokenCredentials_NotFound(credentialsId));
    }

    /**
     * The credentials of the given type stored in the global credentials of the Jenkins root, in every domain.
     * Other credentials providers are not asked.
     */
    @NonNull
    static <C extends Credentials> List<C> systemCredentials(Class<C> type) {
        return DomainCredentials.getCredentials(
                SystemCredentialsProvider.getInstance().getDomainCredentialsMap(),
                type,
                Collections.emptyList(),
                CredentialsMatchers.always());
    }
}
