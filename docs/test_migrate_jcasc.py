#!/usr/bin/env python3
"""
Tests of migrate-jcasc.py. Run with: python3 -m unittest discover -s docs -p 'test_*.py'
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

DOCS = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(DOCS, "migrate-jcasc.py")
FIXTURES = os.path.join(DOCS, os.pardir, "src", "test", "resources", "com", "microsoft", "azure", "util",
                        "AzureCredentialsConfigurationAsCodeTest")

spec = importlib.util.spec_from_file_location("migrate_jcasc", SCRIPT)
migrate_jcasc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(migrate_jcasc)


def yaml(text):
    return textwrap.dedent(text).lstrip("\n")


def credentials(entries):
    """JCasC with the given entries in the global credentials."""
    return yaml("""
        credentials:
          system:
            domainCredentials:
              - credentials:
        """) + textwrap.indent(yaml(entries), " " * 10)


class MigrateTest(unittest.TestCase):

    def migrate(self, text):
        return migrate_jcasc.migrate(text, "jenkins.yaml")

    def assertMigrates(self, before, after):
        migrated, warnings = self.migrate(credentials(before))
        self.assertEqual(credentials(after), migrated)
        self.assertEqual((credentials(after), []), self.migrate(migrated), "migrating again changes nothing")
        return warnings

    def assertUnchanged(self, text):
        migrated, warnings = self.migrate(text)
        self.assertEqual(text, migrated)
        return warnings

    def test_fixture(self):
        with open(os.path.join(FIXTURES, "old-format.yaml"), encoding="utf-8") as f:
            old = f.read()
        with open(os.path.join(FIXTURES, "migrated.yaml"), encoding="utf-8") as f:
            expected = f.read()
        migrated, warnings = self.migrate(old)
        self.assertEqual(expected, migrated)
        self.assertEqual(["credentials secret-wins: dropped certificateId, which was not used because clientSecret "
                          "takes precedence"], warnings)
        self.assertUnchanged(expected)

    def test_crlf_line_endings_are_kept(self):
        before = credentials("""
            - azure:
                id: "sp"
                clientSecret: "the-secret"
            """).replace("\n", "\r\n")
        migrated, warnings = self.migrate(before)
        self.assertEqual(credentials("""
            - azure:
                id: "sp"
                authentication:
                  clientSecret:
                    secret: "the-secret"
            """).replace("\n", "\r\n"), migrated)
        self.assertEqual([], warnings)

    def test_mixed_line_endings_are_left_alone(self):
        before = "jenkins:\r\n  systemMessage: \"hello\"\n"
        migrated, warnings = self.migrate(before)
        self.assertEqual(before, migrated)
        self.assertEqual([], warnings)

    def test_comment_after_the_azure_key(self):
        self.assertEqual([], self.assertMigrates("""
            - azure: # service principal
                id: "sp"
                clientSecret: "the-secret"
            """, """
            - azure: # service principal
                id: "sp"
                authentication:
                  clientSecret:
                    secret: "the-secret"
            """))

    def test_a_client_secret_that_is_only_a_comment_is_empty(self):
        warnings = self.assertMigrates("""
            - azure:
                id: "sp"
                clientSecret: # no secret
                certificateId: "cert"
            """, """
            - azure:
                id: "sp"
                authentication:
                  certificate:
                    credentialsId: "cert"
            """)
        self.assertEqual([], warnings)

    def test_a_client_secret_on_the_next_line_is_not_empty(self):
        warnings = self.assertMigrates("""
            - azure:
                id: "sp"
                clientSecret:
                  "the-secret"
                certificateId: "cert"
            """, """
            - azure:
                id: "sp"
                authentication:
                  clientSecret:
                    secret:
                      "the-secret"
            """)
        self.assertEqual(["credentials sp: dropped certificateId, which was not used because clientSecret takes "
                          "precedence"], warnings)

    def test_an_empty_client_secret_on_the_next_line_is_empty(self):
        self.assertMigrates("""
            - azure:
                id: "sp"
                clientSecret:
                  ""
                certificateId: "cert"
            """, """
            - azure:
                id: "sp"
                authentication:
                  certificate:
                    credentialsId: "cert"
            """)

    def test_a_block_scalar_client_secret(self):
        self.assertMigrates("""
            - azure:
                id: "sp"
                clientSecret: |-
                  the-secret
                certificateId: "cert"
            """, """
            - azure:
                id: "sp"
                authentication:
                  clientSecret:
                    secret: |-
                      the-secret
            """)

    def test_trailing_blank_lines_of_a_kept_block_scalar_move_with_it(self):
        self.assertMigrates("""
            - azure:
                id: "sp"
                certificateId: ""
                tenant: "tenant"
                clientSecret: |+
                  the-secret

            - azure:
                id: "other"
            """, """
            - azure:
                id: "sp"
                authentication:
                  clientSecret:
                    secret: |+
                      the-secret

                tenant: "tenant"
            - azure:
                id: "other"
            """)

    def test_other_azure_mappings_are_left_alone(self):
        self.assertEqual([], self.assertUnchanged(yaml("""
            jenkins:
              securityRealm:
                azure:
                  clientId: "client"
                  clientSecret: "realm-secret"
                  tenant: "tenant"
            unclassified:
              azure:
                clientSecret: "x"
            """)))

    def test_azure_entries_in_other_sequences_are_left_alone(self):
        self.assertEqual([], self.assertUnchanged(yaml("""
            clouds:
              - azure:
                  clientSecret: "x"
            """)))

    def test_block_scalars_are_left_alone(self):
        text = yaml("""
            jenkins:
              systemMessage: |
                Configure credentials like this:
                credentials:
                  - azure:
                      clientSecret: "example"
            credentials:
              system:
                domainCredentials:
                  - credentials:
                      - string:
                          id: "example"
                          description: >
                            - azure:
                                clientSecret: "not this either"
                          secret: "x"
            """)
        self.assertEqual([], self.assertUnchanged(text))

    def test_an_entry_after_a_block_scalar_is_migrated(self):
        self.assertMigrates("""
            - string:
                id: "text"
                description: |
                  - azure:
                      clientSecret: "example"
                secret: "x"
            - azure:
                id: "sp"
                certificateId: "cert"
            """, """
            - string:
                id: "text"
                description: |
                  - azure:
                      clientSecret: "example"
                secret: "x"
            - azure:
                id: "sp"
                authentication:
                  certificate:
                    credentialsId: "cert"
            """)

    def test_items_at_the_indentation_of_their_key(self):
        before = yaml("""
            credentials:
              system:
                domainCredentials:
                - credentials:
                  - azure:
                      id: "sp"
                      certificateId: "cert"
            """)
        migrated, warnings = self.migrate(before)
        self.assertEqual(yaml("""
            credentials:
              system:
                domainCredentials:
                - credentials:
                  - azure:
                      id: "sp"
                      authentication:
                        certificate:
                          credentialsId: "cert"
            """), migrated)
        self.assertEqual([], warnings)

    def test_anchors_and_tags_on_the_entry(self):
        self.assertMigrates("""
            - azure: &sp
                id: "sp"
                clientSecret: "the-secret"
            - azure: !azure # tagged
                id: "other"
                certificateId: "cert"
            """, """
            - azure: &sp
                id: "sp"
                authentication:
                  clientSecret:
                    secret: "the-secret"
            - azure: !azure # tagged
                id: "other"
                authentication:
                  certificate:
                    credentialsId: "cert"
            """)

    def test_an_alias_of_a_migrated_entry(self):
        self.assertEqual([], self.assertMigrates("""
            - azure: &sp
                id: "sp"
                clientSecret: "the-secret"
            - azure: *sp
            """, """
            - azure: &sp
                id: "sp"
                authentication:
                  clientSecret:
                    secret: "the-secret"
            - azure: *sp
            """))

    def test_an_alias_of_a_mapping_with_old_settings_is_reported(self):
        text = yaml("""
            x-azure: &sp
              id: "sp"
              clientSecret: "the-secret"
            credentials:
              system:
                domainCredentials:
                  - credentials:
                      - azure: *sp
            """)
        self.assertEqual(["jenkins.yaml:8: is an alias of *sp, which sets clientSecret or certificateId; "
                          "migrate it by hand"], self.assertUnchanged(text))

    def test_an_alias_without_an_anchor_is_reported(self):
        warnings = self.assertUnchanged(credentials("""
            - azure: *nowhere
            """))
        self.assertEqual(["jenkins.yaml:5: is an alias of *nowhere, whose anchor was not found; check it by hand"],
                         warnings)

    def test_a_merge_key_with_old_settings_is_reported(self):
        text = yaml("""
            x-azure: &defaults
              subscriptionId: "sub"
              clientSecret: "the-secret"
            credentials:
              system:
                domainCredentials:
                  - credentials:
                      - azure:
                          <<: *defaults
                          id: "sp"
            """)
        self.assertEqual(["credentials sp: merges *defaults, which sets clientSecret or certificateId; "
                          "migrate it by hand"], self.assertUnchanged(text))

    def test_a_merge_key_without_old_settings(self):
        text = yaml("""
            x-azure: &defaults
              subscriptionId: "sub"
              authentication:
                clientSecret:
                  secret: "the-secret"
            credentials:
              system:
                domainCredentials:
                  - credentials:
                      - azure:
                          <<: *defaults
                          id: "sp"
            """)
        self.assertEqual([], self.assertUnchanged(text))

    def test_a_flow_mapping_over_several_lines_is_reported(self):
        warnings = self.assertUnchanged(credentials("""
            - azure: {id: "sp",
                subscriptionId: "sub",
                clientSecret: "the-secret"}
            - azure:
                id: "after"
                authentication:
                  clientSecret:
                    secret: "x"
            """))
        self.assertEqual(["jenkins.yaml:5: azure: entry in flow style; migrate it by hand"], warnings)

    def test_a_migrated_flow_mapping_is_not_reported(self):
        self.assertEqual([], self.assertUnchanged(credentials("""
            - azure: {id: "sp", authentication: {clientSecret: {secret: "the-secret"}}}
            """)))

    def test_flow_collections_holding_entries_are_reported(self):
        warnings = self.assertUnchanged(credentials("""
            - {azure: {id: "sp", certificateId: "cert"}}
            """))
        self.assertEqual(["jenkins.yaml:5: azure: entry in flow style; migrate it by hand"], warnings)
        warnings = self.assertUnchanged(yaml("""
            credentials:
              system:
                domainCredentials: [{credentials: [
                  {azure: {id: "sp", certificateId: "cert"}}]}]
            """))
        self.assertEqual(["jenkins.yaml:3: azure: entry in flow style; migrate it by hand"], warnings)

    def test_other_flow_mappings_are_not_reported(self):
        self.assertEqual([], self.assertUnchanged(yaml("""
            jenkins:
              securityRealm: {azure: {clientId: "client",
                clientSecret: "realm-secret"}}
            """)))

    def test_a_flow_collection_that_does_not_end_is_reported(self):
        warnings = self.assertUnchanged(credentials("""
            - azure: {id: "sp",
                clientSecret: "the-secret"
            """))
        self.assertEqual(["jenkins.yaml:5: the flow collection that starts here does not end; the rest of the file "
                          "was not checked"], warnings)

    def test_compact_flow_mappings_are_reported(self):
        warnings = self.assertUnchanged(credentials("""
            - azure: {"id":"sp","clientSecret":"the-secret"}
            - {"azure":{"id":"other",'certificateId':"cert"}}
            """))
        self.assertEqual(["jenkins.yaml:5: azure: entry in flow style; migrate it by hand",
                          "jenkins.yaml:6: azure: entry in flow style; migrate it by hand"], warnings)
        warnings = self.assertUnchanged(yaml("""
            credentials:
              system:
                domainCredentials: [{"credentials":[{"azure":{"id":"sp","certificateId":"cert"}}]}]
            """))
        self.assertEqual(["jenkins.yaml:3: azure: entry in flow style; migrate it by hand"], warnings)

    def test_a_migrated_compact_flow_mapping_is_not_reported(self):
        self.assertEqual([], self.assertUnchanged(credentials("""
            - azure: {"id":"sp","authentication":{"clientSecret":{"secret":"the-secret"}}}
            """)))

    def test_anchors_aliases_and_tags_on_old_settings_are_left_alone(self):
        for value in ('&empty ""', '!!str ""', "*empty"):
            with self.subTest(value=value):
                warnings = self.assertUnchanged(yaml("""
                    x-empty: &empty ""
                    """) + credentials(f"""
                    - azure:
                        id: "sp"
                        clientSecret: {value}
                        certificateId: "cert"
                    """))
                self.assertEqual(["credentials sp: clientSecret is an alias or has an anchor or a tag; migrate it "
                                  "by hand"], warnings)

    def test_an_anchor_on_an_old_setting_on_the_next_line_is_left_alone(self):
        warnings = self.assertUnchanged(credentials("""
            - azure:
                id: "sp"
                clientSecret:
                  &empty ""
                certificateId: "cert"
            """))
        self.assertEqual(["credentials sp: clientSecret is an alias or has an anchor or a tag; migrate it by hand"],
                         warnings)

    def test_an_anchor_on_an_old_key_is_left_alone(self):
        warnings = self.assertUnchanged(credentials("""
            - azure:
                id: "sp"
                &key clientSecret: "the-secret"
            """))
        self.assertEqual(["credentials sp: an old setting has an anchor or a tag; migrate it by hand"], warnings)

    def test_a_dropped_setting_that_defines_an_anchor_is_left_alone(self):
        text = credentials("""
            - azure:
                id: "sp"
                clientSecret: "the-secret"
                certificateId: &shared_cert "cert"
            - certificate:
                id: *shared_cert
            """)
        self.assertEqual(["credentials sp: certificateId is an alias or has an anchor or a tag; migrate it by hand"],
                         self.assertUnchanged(text))

    def test_an_indirect_merge_with_old_settings_is_reported(self):
        text = yaml("""
            x-base: &base
              clientSecret: "the-secret"
            x-azure: &defaults
              <<: *base
              subscriptionId: "sub"
            credentials:
              system:
                domainCredentials:
                  - credentials:
                      - azure:
                          <<: *defaults
                          id: "sp"
            """)
        self.assertEqual(["credentials sp: merges *defaults, which refers to *base, which sets clientSecret or "
                          "certificateId; migrate it by hand"], self.assertUnchanged(text))

    def test_merges_that_refer_to_each_other_end(self):
        text = yaml("""
            x-a: &a
              subscriptionId: "sub"
            x-b: &b
              <<: [*a, *b]
            credentials:
              system:
                domainCredentials:
                  - credentials:
                      - azure:
                          <<: *b
                          id: "sp"
            """)
        self.assertEqual([], self.assertUnchanged(text))

    def test_an_entry_with_a_merge_and_old_settings_is_left_alone(self):
        text = yaml("""
            x-azure: &defaults
              clientSecret: "the-secret"
            credentials:
              system:
                domainCredentials:
                  - credentials:
                      - azure: &sp
                          <<: *defaults
                          id: "sp"
                          certificateId: "cert"
                      - azure: *sp
            """)
        self.assertEqual(["credentials sp: merges *defaults, which sets clientSecret or certificateId; "
                          "migrate it by hand",
                          "credentials sp: has a merge key (<<) and certificateId; migrate it by hand",
                          "jenkins.yaml:11: is an alias of *sp, which sets clientSecret or certificateId; "
                          "migrate it by hand"], self.assertUnchanged(text))

    def test_an_entry_with_a_merge_without_old_settings_and_old_settings_is_left_alone(self):
        text = yaml("""
            x-azure: &defaults
              subscriptionId: "sub"
            credentials:
              system:
                domainCredentials:
                  - credentials:
                      - azure:
                          <<: *defaults
                          id: "sp"
                          clientSecret: "the-secret"
            """)
        self.assertEqual(["credentials sp: has a merge key (<<) and clientSecret; migrate it by hand"],
                         self.assertUnchanged(text))

    def test_a_quoted_scalar_over_several_lines_is_not_read_as_settings(self):
        warnings = self.assertMigrates("""
            - azure:
                id: "sp"
                description: "Use it like this:
                clientSecret: example-only"
                certificateId: "cert"
            """, """
            - azure:
                id: "sp"
                description: "Use it like this:
                clientSecret: example-only"
                authentication:
                  certificate:
                    credentialsId: "cert"
            """)
        self.assertEqual([], warnings)

    def test_comment_like_lines_in_a_block_scalar_are_content(self):
        warnings = self.assertMigrates("""
            - azure:
                id: "sp"
                clientSecret: |
                  prefix
                  #suffix
                certificateId: "cert"
            - azure:
                id: "last"
                clientSecret: |
                  prefix

                  #suffix
                # a comment after the entry
            """, """
            - azure:
                id: "sp"
                authentication:
                  clientSecret:
                    secret: |
                      prefix
                      #suffix
            - azure:
                id: "last"
                authentication:
                  clientSecret:
                    secret: |
                      prefix

                      #suffix
                # a comment after the entry
            """)
        self.assertEqual(["credentials sp: dropped certificateId, which was not used because clientSecret takes "
                          "precedence"], warnings)

    def test_comments_after_a_block_scalar_are_not_content(self):
        self.assertMigrates("""
            - azure:
                id: "sp"
                clientSecret: |
                    the-secret
                  # a comment
            """, """
            - azure:
                id: "sp"
                authentication:
                  clientSecret:
                    secret: |
                        the-secret
                  # a comment
            """)


class CommandLineTest(unittest.TestCase):

    def run_script(self, *args, text):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "jenkins.yaml")
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(text)
            result = subprocess.run([sys.executable, SCRIPT, *args, path], capture_output=True)
            result.stdout = result.stdout.decode("utf-8")
            result.stderr = result.stderr.decode("utf-8")
            with open(path, encoding="utf-8", newline="") as f:
                return result, f.read()

    def test_check_fails_when_something_needs_checking_by_hand(self):
        text = credentials("""
            - azure: {id: "sp", clientSecret: "the-secret"}
            """)
        result, after = self.run_script("--check", text=text)
        self.assertEqual(1, result.returncode)
        self.assertIn("azure: entry in flow style; migrate it by hand", result.stderr)
        self.assertIn("needs checking by hand", result.stderr)
        self.assertEqual(text, after)

    def test_check_fails_when_something_would_change(self):
        result, _ = self.run_script("--check", text=credentials("""
            - azure: # service principal
                clientSecret: "the-secret"
            """))
        self.assertEqual(1, result.returncode)
        self.assertIn("needs migrating", result.stderr)

    def test_check_passes_on_migrated_yaml(self):
        with open(os.path.join(FIXTURES, "migrated.yaml"), encoding="utf-8") as f:
            result, _ = self.run_script("--check", text=f.read())
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("", result.stderr)

    def test_in_place(self):
        with open(os.path.join(FIXTURES, "old-format.yaml"), encoding="utf-8") as f:
            result, after = self.run_script("--in-place", text=f.read())
        with open(os.path.join(FIXTURES, "migrated.yaml"), encoding="utf-8") as f:
            self.assertEqual(f.read(), after)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_crlf_line_endings_are_kept(self):
        before = credentials("""
            - azure:
                id: "sp"
                certificateId: "cert"
            """).replace("\n", "\r\n")
        after = credentials("""
            - azure:
                id: "sp"
                authentication:
                  certificate:
                    credentialsId: "cert"
            """).replace("\n", "\r\n")
        result, _ = self.run_script(text=before)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(after, result.stdout)
        result, in_place = self.run_script("--in-place", text=before)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(after, in_place)
        result, _ = self.run_script("--check", text=after)
        self.assertEqual(0, result.returncode, result.stderr)


if __name__ == "__main__":
    unittest.main()
