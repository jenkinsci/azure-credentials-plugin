package com.microsoft.azure.util;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.azure.identity.ClientAssertionCredential;
import com.azure.identity.ClientSecretCredential;
import com.cloudbees.hudson.plugins.folder.Folder;
import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.CredentialsStore;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.domains.Domain;
import com.microsoft.azure.util.authentication.CertificateAuthentication;
import com.microsoft.azure.util.authentication.ClientSecretAuthentication;
import com.microsoft.azure.util.authentication.IdTokenAuthentication;
import com.microsoft.jenkins.credentials.AzureResourceManagerCache;
import hudson.model.FreeStyleProject;
import hudson.util.Secret;
import org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class AzureCredentialsFederatedTest {

    private static final String TENANT = "11111111-1111-1111-1111-111111111111";
    private static final String CLIENT_ID = "22222222-2222-2222-2222-222222222222";
    private static final String SUBSCRIPTION = "33333333-3333-3333-3333-333333333333";

    @Test
    void consumersGetAClientAssertionCredential(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.GLOBAL, "token", "", Secret.fromString("jwt")));
        addSystemCredentials(federated("sp", "token"));

        assertInstanceOf(ClientAssertionCredential.class, AzureCredentials.getSystemCredentialById("sp"));
        AzureBaseCredentials credential = AzureCredentialUtil.getCredential(null, "sp");
        assertInstanceOf(ClientAssertionCredential.class, AzureCredentials.getTokenCredential(credential));
        assertInstanceOf(ClientAssertionCredential.class, AzureCredentials.getCredentialById(null, "sp"));
        // What azure-vm-agents and others use; building the client does not contact Azure
        assertNotNull(AzureResourceManagerCache.get("sp", SUBSCRIPTION));
    }

    @Test
    void gettersDescribeTheSelectedAuthentication(JenkinsRule j) {
        AzureCredentials credentials = federated("sp", "token");

        assertEquals("token", credentials.getIdTokenCredentialsId());
        assertNull(credentials.getCertificateId());
        assertEquals("", credentials.getPlainClientSecret());
        assertEquals("", credentials.getClientSecret().getPlainText());

        credentials.setAuthentication(new CertificateAuthentication("cert"));
        assertEquals("cert", credentials.getCertificateId());
        assertNull(credentials.getIdTokenCredentialsId());

        credentials.setAuthentication(new ClientSecretAuthentication(Secret.fromString("secret")));
        assertEquals("secret", credentials.getPlainClientSecret());
        assertNull(credentials.getCertificateId());
        assertNull(credentials.getIdTokenCredentialsId());
    }

    @Test
    @SuppressWarnings("deprecation")
    void theOldSettersKeepTheirPrecedence(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("jwt")));
        AzureCredentials credentials = new AzureCredentials(
                CredentialsScope.GLOBAL, "sp", "", SUBSCRIPTION, CLIENT_ID, Secret.fromString("secret"));
        credentials.setTenant(TENANT);
        credentials.setIdTokenCredentialsId("token");
        credentials.setCertificateId("cert");
        addSystemCredentials(credentials);

        // A client secret wins over a certificate and an ID token
        assertInstanceOf(ClientSecretAuthentication.class, credentials.getAuthentication());
        assertInstanceOf(ClientSecretCredential.class, AzureCredentials.getSystemCredentialById("sp"));

        // A certificate wins over an ID token, whichever is set first
        AzureCredentials noSecret =
                new AzureCredentials(CredentialsScope.GLOBAL, "x", "", SUBSCRIPTION, CLIENT_ID, (Secret) null);
        noSecret.setCertificateId("cert");
        noSecret.setIdTokenCredentialsId("token");
        assertEquals("cert", noSecret.getCertificateId());
        assertNull(noSecret.getIdTokenCredentialsId());

        noSecret = new AzureCredentials(CredentialsScope.GLOBAL, "x", "", SUBSCRIPTION, CLIENT_ID, (Secret) null);
        noSecret.setIdTokenCredentialsId("token");
        noSecret.setCertificateId("cert");
        assertEquals("cert", noSecret.getCertificateId());
    }

    @Test
    void missingIdTokenCredentialFailsWhenTheTokenCredentialIsBuilt(JenkinsRule j) throws Exception {
        addSystemCredentials(federated("sp", "missing"));

        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> AzureCredentials.getSystemCredentialById("sp"));
        assertThat(e.getMessage(), containsString("'missing' was not found"));
    }

    @Test
    void noIdTokenSelectedFailsWithAClearMessage(JenkinsRule j) throws Exception {
        addSystemCredentials(federated("sp", null));

        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> AzureCredentials.getSystemCredentialById("sp"));
        assertThat(e.getMessage(), containsString("The ID token (federated credential) is missing"));
    }

    @Test
    void noCertificateSelectedFailsWithAClearMessage(JenkinsRule j) throws Exception {
        AzureCredentials credentials = new AzureCredentials(CredentialsScope.GLOBAL, "sp", "", SUBSCRIPTION, CLIENT_ID);
        credentials.setTenant(TENANT);
        credentials.setAuthentication(new CertificateAuthentication(null));
        addSystemCredentials(credentials);

        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> AzureCredentials.getSystemCredentialById("sp"));
        assertThat(e.getMessage(), containsString("The Certificate is missing"));
    }

    @Test
    void onlyCredentialsAtTheJenkinsRootMayUseAnIdToken(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("jwt")));
        Folder folder = j.jenkins.createProject(Folder.class, "folder");
        FreeStyleProject project = folder.createProject(FreeStyleProject.class, "project");
        CredentialsStore folderStore = null;
        for (CredentialsStore store : CredentialsProvider.lookupStores(folder)) {
            if (store.getContext() == folder) {
                folderStore = store;
            }
        }
        assertNotNull(folderStore);
        folderStore.addCredentials(Domain.global(), federated("folder-sp", "token"));

        AzureBaseCredentials inFolder = AzureCredentialUtil.getCredential(project, "folder-sp");
        assertNotNull(inFolder);
        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> AzureCredentials.getTokenCredential(inFolder));
        assertThat(e.getMessage(), containsString("only be used by an Azure Service Principal stored in the global"));

        // Nor may credentials that are not stored anywhere
        assertThrows(IllegalStateException.class, () -> AzureCredentials.getTokenCredential(federated("x", "token")));
    }

    @Test
    void globalCredentialsCannotUseASystemIdToken(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("jwt")));
        addSystemCredentials(federated("sp", "token"));

        IllegalStateException e =
                assertThrows(IllegalStateException.class, () -> AzureCredentials.getSystemCredentialById("sp"));
        assertThat(e.getMessage(), containsString("'token' has the System scope"));
        AzureBaseCredentials credential = AzureCredentialUtil.getCredential(null, "sp");
        assertThrows(IllegalStateException.class, () -> AzureCredentials.getTokenCredential(credential));
    }

    @Test
    void systemCredentialsCanUseASystemIdToken(JenkinsRule j) throws Exception {
        addSystemCredentials(new StringCredentialsImpl(CredentialsScope.SYSTEM, "token", "", Secret.fromString("jwt")));
        addSystemCredentials(federated(CredentialsScope.SYSTEM, "sp", "token"));

        assertInstanceOf(ClientAssertionCredential.class, AzureCredentials.getSystemCredentialById("sp"));
        AzureBaseCredentials credential = AzureCredentialUtil.getCredential(null, "sp");
        assertInstanceOf(ClientAssertionCredential.class, AzureCredentials.getTokenCredential(credential));
    }

    private static AzureCredentials federated(String id, String idTokenCredentialsId) {
        return federated(CredentialsScope.GLOBAL, id, idTokenCredentialsId);
    }

    private static AzureCredentials federated(CredentialsScope scope, String id, String idTokenCredentialsId) {
        AzureCredentials credentials = new AzureCredentials(scope, id, "", SUBSCRIPTION, CLIENT_ID);
        credentials.setTenant(TENANT);
        credentials.setAuthentication(new IdTokenAuthentication(idTokenCredentialsId));
        return credentials;
    }

    private static void addSystemCredentials(Credentials credentials) throws Exception {
        SystemCredentialsProvider.getInstance().getCredentials().add(credentials);
        SystemCredentialsProvider.getInstance().save();
    }
}
