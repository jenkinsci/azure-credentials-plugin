# Azure Credentials plugin

> ***Important***: This plug-in is maintained by the Jenkins community and won’t be supported by Microsoft as of February 29, 2024.

## About this plugin

Jenkins plugin to manage Azure credentials.

* [General information on how to use credentials in Jenkins](https://plugins.jenkins.io/credentials/)

It supports the following Azure credential types:

1. [Azure Service Principal](https://docs.microsoft.com/en-us/azure/azure-resource-manager/resource-group-create-service-principal-portal),
   with one of the following kinds of **Authentication**:
    * Client secret
    * Certificate (Add the certificate to Jenkins credentials store and reference it in the Azure Service Principal configuration)
    * ID token (federated credential), for [workload identity federation](#workload-identity-federation-no-stored-secret) (no secret or certificate stored in Jenkins)
1. [Azure Managed Identity (MSI)](https://docs.microsoft.com/en-us/azure/active-directory/msi-overview)
1. Basic support for [credentials In Azure Key Vault](https://docs.microsoft.com/en-us/azure/key-vault/key-vault-get-started),
for full support please use the [Azure Key Vault plugin](https://plugins.jenkins.io/azure-keyvault/).

> [!IMPORTANT]
> The **Authentication** of an Azure Service Principal used to be two separate settings, and the Configuration as
> Code format changed with it: `clientSecret` and `certificateId` are now under `authentication`. Saved credentials
> load as before, but old YAML does not.
> See [Choosing how an Azure Service Principal authenticates](docs/authentication-migration.md) for the new format,
> a script that migrates your YAML, and what to back up before upgrading.

## Configuration as Code

```yaml
credentials:
  system:
    domainCredentials:
      - credentials:
          - azure:
              id: "azure-secret"
              scope: GLOBAL
              subscriptionId: "00000000-0000-0000-0000-000000000000"
              clientId: "00000000-0000-0000-0000-000000000000"
              tenant: "00000000-0000-0000-0000-000000000000"
              azureEnvironmentName: "Azure"
              authentication:
                clientSecret:
                  secret: "${AZURE_CLIENT_SECRET}"
          - azure:
              id: "azure-certificate"
              scope: GLOBAL
              subscriptionId: "00000000-0000-0000-0000-000000000000"
              clientId: "00000000-0000-0000-0000-000000000000"
              tenant: "00000000-0000-0000-0000-000000000000"
              authentication:
                certificate:
                  credentialsId: "azure-certificate-pfx" # a Certificate credential
```

For an ID token, see [workload identity federation](#workload-identity-federation-no-stored-secret).

## Workload identity federation (no stored secret)

An Azure Service Principal can authenticate with an ID token that Jenkins issues itself instead of a client secret or
certificate, using a [federated identity credential](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation).
This is meant for controllers running outside Azure; inside Azure, use an Azure Managed Identity instead.

Jenkins issues the ID tokens with the [OpenID Connect Provider plugin](https://plugins.jenkins.io/oidc-provider/).

1. Install the OpenID Connect Provider plugin and add an **OpenID Connect id token** credential to the global
   credentials (**Manage Jenkins** » **Credentials** » **System** » **Global credentials**).
   Set its audience to `api://AzureADTokenExchange`, and prefer the **System** scope so that builds cannot use it.
   After saving, **Update** the credential to see its issuer URI, by default `https://your-jenkins/oidc`.
2. In Microsoft Entra ID, open the app registration of the service principal and go to
   **Certificates & secrets** » **Federated credentials** » **Add credential**, scenario **Other issuer**:
   * **Issuer**: the issuer URI from step 1.
   * **Subject identifier**: the `sub` claim of the tokens. Tokens used outside builds, as here, get the *global*
     claim templates (**Manage Jenkins** » **Security** » **OpenID Connect**), whose default subject is the Jenkins URL,
     e.g. `https://your-jenkins/` (with the trailing slash). The subject must match exactly.
   * **Audience**: `api://AzureADTokenExchange` (the default).

   Or with the Azure CLI:
   ```bash
   az ad app federated-credential create --id "$APP_ID" --parameters '{
     "name": "jenkins",
     "issuer": "https://your-jenkins/oidc",
     "subject": "https://your-jenkins/",
     "audiences": ["api://AzureADTokenExchange"]
   }'
   ```

   A user-assigned managed identity can be used instead of an app registration: add the federated credential to the
   managed identity (**Settings** » **Federated credentials**, or `az identity federated-credential create` with
   `--issuer`, `--subject` and `--audiences`) and use its client ID in step 3. System-assigned managed identities
   cannot have federated credentials.
3. Add an **Azure Service Principal** credential to the global credentials with the subscription, client and tenant IDs.
   Choose the **ID token (federated credential)** authentication and select the id token credential.
   **Verify Service Principal** checks that Entra ID accepts the token.

A new ID token is minted each time Azure needs a new access token, so nothing long-lived is stored.

> [!IMPORTANT]
> Entra ID must be able to fetch the issuer's discovery document (`<issuer>/.well-known/openid-configuration`) and keys
> (`<issuer>/jwks`) over the internet, over HTTPS with a publicly trusted certificate.
> If your Jenkins is not reachable from the internet, set a custom **Issuer URI** on the id token credential and publish
> those two static JSON files there (for example in a public storage account or static website); after saving, the
> credential's form shows what to publish. Re-saving the id token credential generates a new key pair, so publish the
> keys again afterwards. See [picking an issuer](https://github.com/jenkinsci/oidc-provider-plugin#picking-an-issuer)
> in the OpenID Connect Provider plugin.

Limitations:

* Only an Azure Service Principal in the global credentials of the Jenkins root can use an ID token, and the id token
  credential must be stored in the global credentials too; credentials from other providers, such as the Azure Key
  Vault plugin, are not used. This stops someone who can configure credentials in a folder from borrowing the identity
  of the Jenkins root.
* An Azure Service Principal can only use an ID token whose scope is at least as broad as its own: one with the
  global scope, which builds can use, needs an ID token with the global scope. Give both the system scope unless
  builds need the Azure Service Principal.
* The `azureServicePrincipal` binding gives builds no client secret for these credentials. To use federation from a
  build, the build needs an id token credential of its own, with the global scope, at the Jenkins root or in a folder
  (one with the system scope cannot be bound in a build). Tokens bound in a build get the *build* claim templates,
  whose default subject is the job URL, such as `https://your-jenkins/job/my-folder/job/my-job/`, so the app
  registration needs another federated credential with the issuer of that id token credential (a folder's has the
  folder in its path, such as `https://your-jenkins/oidc/job/my-folder`) and that subject. Bind the id token
  and run `az login --service-principal -u "$AZURE_CLIENT_ID" -t "$AZURE_TENANT_ID" --federated-token "$ID_TOKEN"`.
* The endpoint overrides in the advanced settings apply to client secrets and certificates, not to ID tokens. With
  an ID token, the endpoints of the selected Azure environment are used, so the ID token is only ever sent to that
  environment's Microsoft Entra ID endpoint, whoever can change the Azure Service Principal. Custom endpoints, such as
  Azure Stack's, cannot be used with an ID token.
* Plugins that build their own Azure clients from the client secret, instead of calling
  `AzureCredentials.getTokenCredential`, do not support it.

With [Configuration as Code](https://plugins.jenkins.io/configuration-as-code/):

```yaml
credentials:
  system:
    domainCredentials:
      - credentials:
          - idToken:
              id: "azure-id-token"
              scope: SYSTEM
              audience: "api://AzureADTokenExchange"
          - azure:
              id: "azure-federated"
              scope: SYSTEM
              subscriptionId: "00000000-0000-0000-0000-000000000000"
              clientId: "00000000-0000-0000-0000-000000000000"
              tenant: "00000000-0000-0000-0000-000000000000"
              azureEnvironmentName: "Azure"
              authentication:
                idToken:
                  credentialsId: "azure-id-token"
```

## Using AzureCredentials in a job (freestyle / pipeline)

### Freestyle

In freestyle jobs, click `Use secret text(s) or file(s)` in the `Build Environment` in the configuration page and 
add a `Azure Service Principal` item, which allows you to add credential bindings
where the *Variable* value will be used as the name of the environment variable
that your build can use to access the value of the credential.

With the default variable names you can reference the service principal as the following:

```bash
echo "My client id is $AZURE_CLIENT_ID"
echo "My client secret is $AZURE_CLIENT_SECRET"
echo "My tenant id is $AZURE_TENANT_ID"
echo "My subscription id is $AZURE_SUBSCRIPTION_ID"
```

### Scripted pipeline

In scripted pipelines, there are two ways to construct this binding:

1.  With defaults, which will read specified service principal into four predefined environment variables: 
    `AZURE_SUBSCRIPTION_ID`,
    `AZURE_CLIENT_ID`,
    `AZURE_CLIENT_SECRET`,
    `AZURE_TENANT_ID`.
    
Sample pipeline code:

 ```groovy
 withCredentials([azureServicePrincipal('credentials_id')]) {
     sh 'az login --service-principal -u $AZURE_CLIENT_ID -p $AZURE_CLIENT_SECRET -t $AZURE_TENANT_ID'
 }
 ```

2.  With custom name, where you can control the names of the variables. Sample pipeline code:

 ```groovy
 withCredentials([azureServicePrincipal(credentialsId: 'credentials_id',
                                     subscriptionIdVariable: 'SUBS_ID',
                                     clientIdVariable: 'CLIENT_ID',
                                     clientSecretVariable: 'CLIENT_SECRET',
                                     tenantIdVariable: 'TENANT_ID')]) {
     sh 'az login --service-principal -u $CLIENT_ID -p $CLIENT_SECRET -t $TENANT_ID'
 }
 ```

### Declarative pipeline

In declarative pipeline it will add extra environment variables based off of the variable name you requested.

If you did `MY_CRED = credentials('credentials_id')`

You will get:
- `MY_CRED_CLIENT_ID`
- `MY_CRED_CLIENT_SECRET`
- `MY_CRED_TENANT_ID`
- `MY_CRED_SUBSCRIPTION_ID`

```groovy

pipeline {
  environment {
    MY_CRED = credentials('credentials_id')
  }

  stages {
    stage('build') {
      steps {
          sh 'az login --service-principal -u $MY_CRED_CLIENT_ID -p $MY_CRED_CLIENT_SECRET -t $MY_CRED_TENANT_ID'
      }
    }
  }
}

```

## Using Azure credentials in your own Jenkins plugin

1. Update your project POM file to reference `azure-credentials` plugin and necessary dependencies:

```xml
<dependencies>
   <dependency>
       <groupId>org.jenkins-ci.plugins</groupId>
       <artifactId>azure-credentials</artifactId>
       <version>${azure-credentials.version}</version>
   </dependency>
</dependencies>
```

1. Add the credential selector in the `config.jelly` and `Descriptor`
```xml
 <f:entry title="${%Azure Credential}" field="credentialsId">
     <c:select expressionAllowed="false"/>
 </f:entry>
```
```java
public ListBoxModel doFillAzureCredentialsIdItems(@AncestorInPath Item owner) {
    StandardListBoxModel result = new StandardListBoxModel();
    result.add("--- Select Azure Credentials ---", "");

    if (owner == null) {
        if (!Jenkins.get().hasPermission(Jenkins.ADMINISTER)) {
            return result;
        }
    } else {
        if (!owner.hasPermission(Item.EXTENDED_READ)
                && !owner.hasPermission(CredentialsProvider.USE_ITEM)) {
            return result;
        }
    }
    return result
            .includeEmptyValue()
            .includeMatchingAs(
                    ACL.SYSTEM,
                    owner,
                    AzureBaseCredentials.class,
                    Collections.emptyList(),
                    CredentialsMatchers.instanceOf(
                            AzureBaseCredentials.class));
}
```

1. Build the Azure client from the credential

```java
public AzureResourceManager getResourceManager(String credentialId) {
    // Pass an Item instead of null if you're in a job/run context
   AzureBaseCredentials credential = AzureCredentialUtil.getCredential(null, credentialId);
   AzureProfile profile = new AzureProfile(azureCredentials.getAzureEnvironment());
   TokenCredential tokenCredential = AzureCredentials.getTokenCredential(azureCredentials);

   return AzureResourceManager
           .configure()
           .withHttpClient(HttpClientRetriever.get())
           .authenticate(tokenCredential, profile)
           .withSubscription(subscriptionId);
}
```

## Getting an iterator to all SYSTEM owned Azure Credentials

```java
CredentialsProvider
        .lookupCredentials(
           AzureBaseCredentials.class,
           null,
           ACL.SYSTEM,
           Collections.emptyList()
        );
```
