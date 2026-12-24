# Choosing how an Azure Service Principal authenticates

An **Azure Service Principal** credential has an **Authentication** setting with one of three kinds:

| Kind                              | Settings                                                     | JCasC symbol   |
|-----------------------------------|--------------------------------------------------------------|----------------|
| Client secret                     | `secret`: the client secret                                  | `clientSecret` |
| Certificate                       | `credentialsId`: the ID of a certificate credential          | `certificate`  |
| ID token (federated credential)   | `credentialsId`: the ID of a secret text credential (ID token) | `idToken`      |

Older versions showed the client secret and the certificate side by side, as *Client Secret* and *Or,
Certificate*, and used the client secret if it was filled in. Now only one is saved, and the form shows only its
settings. The ID token is new.

The endpoint overrides in the advanced settings (*Override Management Endpoint*, *Override Microsoft Entra ID
Endpoint*, *Override Resource Manager Endpoint* and *Override Graph Endpoint*) apply to client secrets and
certificates, not to ID tokens. With an ID token, the endpoints of the selected Azure environment are used, so the
ID token is only sent to that environment's Microsoft Entra ID endpoint.

## Saved configuration

Credentials saved by older versions load as they are, with the authentication they used:

1. the client secret, if it is not empty,
2. else the certificate, if one is selected,
3. else an empty client secret.

The settings that were not used are dropped the next time the credentials are saved.

## Configuration as Code

The JCasC format changed and old YAML no longer loads: `clientSecret` and `certificateId` are now under
`authentication`.

Before:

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
              clientSecret: "${AZURE_CLIENT_SECRET}"
              tenant: "00000000-0000-0000-0000-000000000000"
          - azure:
              id: "azure-certificate"
              scope: GLOBAL
              subscriptionId: "00000000-0000-0000-0000-000000000000"
              clientId: "00000000-0000-0000-0000-000000000000"
              certificateId: "azure-certificate-pfx"
              tenant: "00000000-0000-0000-0000-000000000000"
```

After:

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
              authentication:
                clientSecret:
                  secret: "${AZURE_CLIENT_SECRET}"
              tenant: "00000000-0000-0000-0000-000000000000"
          - azure:
              id: "azure-certificate"
              scope: GLOBAL
              subscriptionId: "00000000-0000-0000-0000-000000000000"
              clientId: "00000000-0000-0000-0000-000000000000"
              authentication:
                certificate:
                  credentialsId: "azure-certificate-pfx"
              tenant: "00000000-0000-0000-0000-000000000000"
```

An ID token is set the same way, with `idToken` and the `credentialsId` of the secret text credential:

```yaml
              authentication:
                idToken:
                  credentialsId: "azure-id-token"
```

Without `authentication`, the credentials authenticate with an empty client secret, which Entra ID rejects.

### Migration script

[`migrate-jcasc.py`](migrate-jcasc.py) rewrites the `azure:` entries of JCasC YAML files. It needs only Python 3:

```bash
python3 migrate-jcasc.py jenkins.yaml > jenkins.migrated.yaml   # print the result
python3 migrate-jcasc.py --in-place jenkins.yaml casc.d/*.yaml  # rewrite the files
python3 migrate-jcasc.py --check jenkins.yaml                   # exit status 1 if anything needs doing
```

What it does:

* In every `azure:` entry of a `credentials:` sequence it replaces `clientSecret` and `certificateId` with
  `authentication`, picking the one that older versions used, in the order above. A value counts as empty when it
  is empty, `null` or `~`, or only a comment, and a value on the lines after its key counts too. It warns about each
  value it drops, and if the chosen client secret is a variable (`${...}`) that may have been empty at runtime, in
  which case older versions used the certificate instead.
* Values are copied as they are, with their quotes, variables and comments; block scalars (`|`, `>`) and values on
  the following lines move along. Lines of a block scalar that start with `#` are part of it, and the lines of a
  quoted scalar, such as a `description` over several lines, are not read as settings.
* Other `azure:` mappings, such as the Azure AD security realm's, and the contents of block scalars, such as an
  example in `systemMessage: |`, are left alone.
* It edits the file line by line, so the rest of it (comments, ordering, anchors) stays the same. Running it again
  changes nothing.

Its limits, each reported with a warning and left for you to change by hand. Such an entry is left unchanged as a
whole, and aliases of it are reported too:

* Entries in flow style (`- azure: {id: x, clientSecret: y}` or `{"id":"x","clientSecret":"y"}`, also over several
  lines or inside a flow sequence) that have old settings.
* Old settings that are aliases or have an anchor or a tag (`clientSecret: *secret`,
  `certificateId: &cert "my-certificate"`, `clientSecret: !!str ""`), because it cannot tell what they resolve to or
  where else they are used.
* Entries that have a merge key (`<<: *azure-defaults`) and old settings of their own.
* Aliases (`- azure: *sp`) and merge keys whose anchor sets old settings, directly or through other aliases and
  merge keys in it, unless the anchor is on an `azure:` entry that it migrates. Anchors and tags on an entry itself
  (`- azure: &sp`) are fine.
* Entries that already have `authentication` and also have old settings.
* A flow collection or quoted scalar that does not end, after which nothing is checked.

It does not see YAML built by templates or scripts. `--check` exits with status 1 when a file would change or has
any of these warnings, so a clean `--check` means there is nothing left to do.

Check the result with `--check`, and by loading it into a test controller before you use it.

## Java API

Plugins that use these credentials keep working:

* `AzureCredentials.getTokenCredential`, `getCredentialById` and `getServicePrincipal` build or return the same as
  before, for every kind.
* `getSystemCredentialById` builds the same as before for client secrets. For a certificate, it now looks only in
  the global credentials of the Jenkins root, without asking other credentials providers, as it already did for the
  Azure credentials themselves. Release 444.v97d1a_0335484 looked the certificate up through every credentials
  provider, as the system and then as the current user, so a certificate that is only in another provider, such as
  Azure Key Vault, or in the user's own credentials is no longer found there. `getTokenCredential` and
  `getCredentialById` still look it up as before.
* `getClientSecret()` and `getPlainClientSecret()` return the client secret when the credentials authenticate with
  one, and an empty secret or string otherwise, as before.
* `getCertificateId()` returns the ID when a certificate is selected, and `null` otherwise.
* The constructor that takes a `Secret clientSecret` still creates credentials with a client secret.
  `setCertificateId` is deprecated but still works with the old precedence: it selects the certificate unless a
  non-empty client secret is already selected.
* The form methods `AzureCredentials.DescriptorImpl.doVerifyConfiguration`, with the client secret and certificate
  as parameters, and `doFillCertificateIdItems` are gone: each kind of authentication has its own
  `doVerifyConfiguration`, and the certificate kind its own `doFillCredentialsIdItems`.
* New code should use `getAuthentication()` and `setAuthentication(ServicePrincipalAuthentication)` with
  `ClientSecretAuthentication`, `CertificateAuthentication` or `IdTokenAuthentication`, from the package
  `com.microsoft.azure.util.authentication`. Other plugins can add kinds by extending
  `ServicePrincipalAuthentication` and `ServicePrincipalAuthenticationDescriptor`.

## Downgrading

Older versions cannot read credentials saved in the new format: they lose their client secret or certificate, and
may fail to load them; they cannot use ID tokens at all. Back up `$JENKINS_HOME/credentials.xml` (and the
credentials of folders and users, in their `config.xml` files) before you upgrade, and restore the backup if you go
back to an older version. Keep a copy of your old JCasC YAML too.
