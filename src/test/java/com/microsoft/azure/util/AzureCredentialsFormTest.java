package com.microsoft.azure.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.microsoft.azure.util.authentication.CertificateAuthentication;
import com.microsoft.azure.util.authentication.ClientSecretAuthentication;
import com.microsoft.azure.util.authentication.IdTokenAuthentication;
import com.microsoft.azure.util.authentication.ServicePrincipalAuthentication;
import hudson.util.Secret;
import java.net.URL;
import java.util.List;
import net.sf.json.JSONObject;
import org.htmlunit.HttpMethod;
import org.htmlunit.WebRequest;
import org.htmlunit.html.DomElement;
import org.htmlunit.html.HtmlPage;
import org.htmlunit.util.NameValuePair;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class AzureCredentialsFormTest {

    private static final String CREDENTIAL_URL = "manage/credentials/store/system/domain/_/credential/";

    @Test
    void theFormShowsTheSelectedAuthentication(JenkinsRule j) throws Exception {
        add(new IdTokenAuthentication("oidc"));
        add(new CertificateAuthentication("cert"));

        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            // The dialog is a fragment of a page, without the scripts that its controls need
            wc.setJavaScriptEnabled(false);
            assertSelected(wc, "IdTokenAuthentication", "ID token (federated credential)");
            assertSelected(wc, "CertificateAuthentication", "Certificate");
        }
    }

    @Test
    void theIdTokenIsCheckedAndVerifiedWithTheScope(JenkinsRule j) throws Exception {
        add(new IdTokenAuthentication("oidc"));

        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            wc.setJavaScriptEnabled(false);
            HtmlPage page = wc.goTo(CREDENTIAL_URL + "IdTokenAuthentication/updateDialog");
            assertEquals(1, page.getElementsByName("_.scope").size());
            List<DomElement> idToken = page.getElementsByName("_.credentialsId").stream()
                    .filter(e -> e.getAttribute("checkUrl").contains("IdTokenAuthentication"))
                    .toList();
            assertEquals(1, idToken.size());
            assertTrue(idToken.get(0).getAttribute("checkDependsOn").contains("../scope"));
            DomElement verify = page.getFirstByXPath("//button[contains(@class,'azure-credentials-verify')]");
            assertTrue(verify.getAttribute("data-fields").contains("scope"));
        }
    }

    @Test
    void newCredentialsStartWithAClientSecret(JenkinsRule j) {
        ServicePrincipalAuthentication authentication = j.jenkins
                .getDescriptorByType(AzureCredentials.DescriptorImpl.class)
                .getDefaultAuthentication();
        assertEquals(
                "",
                assertInstanceOf(ClientSecretAuthentication.class, authentication)
                        .getSecret()
                        .getPlainText());
    }

    @Test
    void submittingTheFormBindsTheAuthentication(JenkinsRule j) throws Exception {
        add(new ClientSecretAuthentication(Secret.fromString("old-secret")));
        String id = "ClientSecretAuthentication";

        try (JenkinsRule.WebClient wc = j.createWebClient()) {
            submit(j, wc, id, kind(IdTokenAuthentication.class).element("credentialsId", "oidc"));
            assertEquals(
                    "oidc",
                    assertInstanceOf(
                                    IdTokenAuthentication.class, credentials(id).getAuthentication())
                            .getCredentialsId());
            assertEquals("", credentials(id).getPlainClientSecret());

            submit(j, wc, id, kind(CertificateAuthentication.class).element("credentialsId", "cert"));
            assertEquals("cert", credentials(id).getCertificateId());

            submit(j, wc, id, kind(ClientSecretAuthentication.class).element("secret", "new-secret"));
            assertEquals("new-secret", credentials(id).getPlainClientSecret());
            assertNull(credentials(id).getCertificateId());
        }
    }

    private static void assertSelected(JenkinsRule.WebClient wc, String id, String title) throws Exception {
        HtmlPage page = wc.goTo(CREDENTIAL_URL + id + "/updateDialog");
        List<DomElement> selected = page.getByXPath("//select[contains(@class,'dropdownList')]/option[@selected]");
        assertEquals(1, selected.size());
        assertEquals(title, selected.get(0).getTextContent().trim());
    }

    private static JSONObject kind(Class<? extends ServicePrincipalAuthentication> type) {
        return new JSONObject().element("stapler-class", type.getName()).element("$class", type.getName());
    }

    private static void submit(JenkinsRule j, JenkinsRule.WebClient wc, String id, JSONObject authentication)
            throws Exception {
        JSONObject json = new JSONObject()
                .element("stapler-class", AzureCredentials.class.getName())
                .element("$class", AzureCredentials.class.getName())
                .element("scope", "GLOBAL")
                .element("subscriptionId", "33333333-3333-3333-3333-333333333333")
                .element("clientId", "22222222-2222-2222-2222-222222222222")
                .element("tenant", "11111111-1111-1111-1111-111111111111")
                .element("azureEnvironmentName", "Azure")
                .element("authentication", authentication)
                .element("id", id)
                .element("description", "");
        WebRequest request =
                new WebRequest(new URL(j.getURL(), CREDENTIAL_URL + id + "/updateSubmit"), HttpMethod.POST);
        request.setRequestParameters(List.of(new NameValuePair("json", json.toString())));
        wc.addCrumb(request);
        wc.getPage(request);
    }

    private static void add(ServicePrincipalAuthentication authentication) throws Exception {
        AzureCredentials credentials = new AzureCredentials(
                CredentialsScope.GLOBAL,
                authentication.getClass().getSimpleName(),
                "",
                "33333333-3333-3333-3333-333333333333",
                "22222222-2222-2222-2222-222222222222");
        credentials.setTenant("11111111-1111-1111-1111-111111111111");
        credentials.setAuthentication(authentication);
        SystemCredentialsProvider.getInstance().getCredentials().add(credentials);
        SystemCredentialsProvider.getInstance().save();
    }

    private static AzureCredentials credentials(String id) {
        return (AzureCredentials) AzureCredentialUtil.getCredential(null, id);
    }
}
