# Choosing how an Azure Service Principal authenticates

An **Azure Service Principal** credential has an **Authentication** setting with one of three kinds:

| Kind                              | Settings                                                     | JCasC symbol   |
|-----------------------------------|--------------------------------------------------------------|----------------|
| Client secret                     | `secret`: the client secret                                  | `clientSecret` |
| Certificate                       | `credentialsId`: the ID of a certificate credential          | `certificate`  |
| ID token (federated credential)   | `credentialsId`: the ID of a secret text credential (ID token) | `idToken`      |

Older versions showed the three side by side, as *Client Secret*, *Or, Certificate* and *Or, ID token (federated
credential)*, and used the first one that was filled in. Now only one is saved, and the form shows only its
settings.

## Saved configuration

Credentials saved by older versions load as they are, with the authentication they used:

1. the client secret, if it is not empty,
2. else the certificate, if one is selected,
3. else the ID token, if one is selected,
4. else an empty client secret.

The settings that were not used are dropped the next time the credentials are saved.

## Configuration as Code

The JCasC format changed and old YAML no longer loads: `clientSecret`, `certificateId` and `idTokenCredentialsId`
are now under `authentication`.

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
          - azure:
              id: "azure-federated"
              scope: GLOBAL
              subscriptionId: "00000000-0000-0000-0000-000000000000"
              clientId: "00000000-0000-0000-0000-000000000000"
              idTokenCredentialsId: "azure-id-token"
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
          - azure:
              id: "azure-federated"
              scope: GLOBAL
              subscriptionId: "00000000-0000-0000-0000-000000000000"
              clientId: "00000000-0000-0000-0000-000000000000"
              authentication:
                idToken:
                  credentialsId: "azure-id-token"
              tenant: "00000000-0000-0000-0000-000000000000"
```

Without `authentication`, the credentials authenticate with an empty client secret, which Entra ID rejects.

### Migration script

[`migrate-jcasc.py`](migrate-jcasc.py) rewrites the `azure:` entries of JCasC YAML files. It needs only Python 3:

```bash
python3 migrate-jcasc.py jenkins.yaml > jenkins.migrated.yaml   # print the result
python3 migrate-jcasc.py --in-place jenkins.yaml casc.d/*.yaml  # rewrite the files
python3 migrate-jcasc.py --check jenkins.yaml                   # exit status 1 if anything would change
```

What it does:

* In every `azure:` entry it replaces `clientSecret`, `certificateId` and `idTokenCredentialsId` with
  `authentication`, picking the one that older versions used, in the order above. It warns about each value it
  drops, and if the chosen client secret is a variable (`${...}`) that may have been empty at runtime, in which
  case older versions used the certificate or the ID token instead.
* Values are copied as they are, with their quotes, variables and comments; block scalars (`|`, `>`) move along.
* It edits the file line by line, so the rest of it (comments, ordering, anchors) stays the same. Running it again
  changes nothing.

Its limits:

* Only `azure:` entries written as block mappings, one setting per line, are changed. Entries in flow style
  (`- azure: {id: x, clientSecret: y}`) are reported and left for you to change by hand.
* It does not follow anchors and aliases (`<<: *azure-defaults`), nor YAML built by templates or scripts.
* Entries that already have `authentication` are left alone, with a warning if they also have old settings.

Check the result with `--check`, and by loading it into a test controller before you use it.

## Java API

Plugins that use these credentials keep working:

* `AzureCredentials.getTokenCredential`, `getCredentialById`, `getSystemCredentialById` and `getServicePrincipal`
  build or return the same as before, for every kind.
* `getClientSecret()` and `getPlainClientSecret()` return the client secret when the credentials authenticate with
  one, and an empty secret or string otherwise, as before.
* `getCertificateId()` and `getIdTokenCredentialsId()` return the ID when that kind is selected, and `null`
  otherwise.
* The constructor that takes a `Secret clientSecret` still creates credentials with a client secret.
  `setCertificateId` and `setIdTokenCredentialsId` are deprecated but still work with the old precedence: they
  select the certificate or the ID token unless a kind that took precedence before (a non-empty client secret, or a
  certificate over an ID token) is already selected.
* New code should use `getAuthentication()` and `setAuthentication(ServicePrincipalAuthentication)` with
  `ClientSecretAuthentication`, `CertificateAuthentication` or `IdTokenAuthentication`, from the package
  `com.microsoft.azure.util.authentication`. Other plugins can add kinds by extending
  `ServicePrincipalAuthentication` and `ServicePrincipalAuthenticationDescriptor`.

## Downgrading

Older versions cannot read credentials saved in the new format: they lose their client secret, certificate or ID
token, and may fail to load them. Back up `$JENKINS_HOME/credentials.xml` (and the credentials of folders and users,
in their `config.xml` files) before you upgrade, and restore the backup if you go back to an older version. Keep a
copy of your old JCasC YAML too.
