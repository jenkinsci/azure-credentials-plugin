#!/usr/bin/env python3
"""
Migrates Configuration as Code (JCasC) YAML for Azure Service Principal credentials (`azure:`) of the Azure
Credentials plugin to the `authentication` setting:

    clientSecret: "${SECRET}"         ->  authentication:
                                            clientSecret:
                                              secret: "${SECRET}"

    certificateId: "my-certificate"   ->  authentication:
                                            certificate:
                                              credentialsId: "my-certificate"

    idTokenCredentialsId: "id-token"  ->  authentication:
                                            idToken:
                                              credentialsId: "id-token"

When more than one of them is set, the one that older versions used is kept, as they did: the client secret if it
is not empty, else the certificate, else the ID token. The others are dropped, with a warning.

The file is edited line by line, so comments, ordering, quoting and anchors elsewhere stay as they are. Only
`azure:` entries written as block mappings (one setting per line) are changed; entries written in flow style
(`azure: {id: ..., clientSecret: ...}`) are reported and left alone. Running it on migrated YAML changes nothing.

Usage:
    python3 migrate-jcasc.py jenkins.yaml > jenkins.migrated.yaml
    python3 migrate-jcasc.py --in-place jenkins.yaml other.yaml
    python3 migrate-jcasc.py --check jenkins.yaml     # exit status 1 if anything would change

Needs only Python 3. See authentication-migration.md for what changes.
"""
import argparse
import re
import sys

OLD_KEYS = ("clientSecret", "certificateId", "idTokenCredentialsId")
# old key: (symbol of the kind, its setting)
KINDS = {
    "clientSecret": ("clientSecret", "secret"),
    "certificateId": ("certificate", "credentialsId"),
    "idTokenCredentialsId": ("idToken", "credentialsId"),
}

AZURE_KEY = re.compile(r"^(?P<indent>\s*)(?P<dash>-\s+)?(?P<quote>[\"']?)azure(?P=quote)\s*:(?P<rest>.*)$")
KEY = re.compile(r"^(?P<indent>\s*)(?P<quote>[\"']?)(?P<key>[A-Za-z0-9_]+)(?P=quote)\s*:(?:\s+|$)(?P<value>.*)$")


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def is_blank_or_comment(line):
    stripped = line.strip()
    return stripped == "" or stripped.startswith("#")


def strip_comment(value):
    """The scalar of a value without a trailing comment."""
    value = value.strip()
    if value[:1] in ("'", '"'):
        quote = value[0]
        end = 1
        while end < len(value):
            if value[end] == quote:
                if quote == "'" and value[end + 1:end + 2] == "'":
                    end += 2
                    continue
                if quote == '"' and value[end - 1] == "\\":
                    end += 1
                    continue
                return value[:end + 1]
            end += 1
        return value
    return re.split(r"\s+#", value, maxsplit=1)[0].strip()


def is_empty(value):
    scalar = strip_comment(value)
    if scalar[:1] in ("|", ">"):
        return False
    return scalar in ("", "''", '""', "~", "null", "Null", "NULL")


def uses_variable(value):
    return "${" in value


class Setting:
    def __init__(self, index, key, value, lines):
        self.index = index  # where its first line is
        self.key = key
        self.value = value  # the text after "key:" on its line
        self.lines = lines  # the line itself and any continuation lines (block scalars)


def migrate_entry(lines, start, child_indent, end, name, warnings):
    """Rewrites the settings of one azure: entry, lines[start:end] being its children. Returns the new lines."""
    settings = {}
    first = None
    keys_at_child_level = []
    i = start
    while i < end:
        line = lines[i]
        match = KEY.match(line)
        if match and indent_of(line) == child_indent and not is_blank_or_comment(line):
            key = match.group("key")
            keys_at_child_level.append(key)
            if key in OLD_KEYS:
                j = i + 1
                while j < end and (is_blank_or_comment(lines[j]) or indent_of(lines[j]) > child_indent):
                    j += 1
                # leave trailing blank lines and comments where they are
                while j > i + 1 and is_blank_or_comment(lines[j - 1]):
                    j -= 1
                settings[key] = Setting(i, key, match.group("value"), lines[i:j])
                if first is None:
                    first = i
                i = j
                continue
        i += 1

    if not settings:
        return lines[start:end]
    if "authentication" in keys_at_child_level:
        warnings.append(f"{name}: has both 'authentication' and {', '.join(settings)}; left unchanged")
        return lines[start:end]

    secret = settings.get("clientSecret")
    certificate = settings.get("certificateId")
    id_token = settings.get("idTokenCredentialsId")
    if secret and not is_empty(secret.value):
        chosen = secret
    elif certificate and not is_empty(certificate.value):
        chosen = certificate
    elif id_token and not is_empty(id_token.value):
        chosen = id_token
    else:
        chosen = secret
    if chosen is None:
        # Only empty certificate or ID token settings: older versions used an empty client secret
        warnings.append(f"{name}: no client secret, certificate or ID token; it authenticates with an empty "
                        f"client secret, as before")
    for setting in settings.values():
        if setting is chosen or is_empty(setting.value):
            continue
        warnings.append(f"{name}: dropped {setting.key}, which was not used because "
                        f"{chosen.key} takes precedence")
        if uses_variable(chosen.value):
            warnings.append(f"{name}: {chosen.key} is a variable; if it was empty at runtime, {setting.key} "
                            f"was used instead, so check which one you need")

    prefix = " " * child_indent
    replacement = []
    if chosen is not None:
        symbol, field = KINDS[chosen.key]
        replacement.append(f"{prefix}authentication:\n")
        replacement.append(f"{prefix}  {symbol}:\n")
        replacement.append(f"{prefix}    {field}:{' ' if chosen.value else ''}{chosen.value.rstrip()}\n")
        # continuation lines of a block scalar move along with the value, four columns further in
        for continuation in chosen.lines[1:]:
            replacement.append(("    " + continuation) if continuation.strip() else continuation)

    removed = set()
    for setting in settings.values():
        removed.update(range(setting.index, setting.index + len(setting.lines)))

    result = []
    for i in range(start, end):
        if i == first:
            result.extend(replacement)
        if i not in removed:
            result.append(lines[i])
    return result


def entry_name(lines, start, end, child_indent, fallback):
    for i in range(start, end):
        match = KEY.match(lines[i])
        if match and indent_of(lines[i]) == child_indent and match.group("key") == "id":
            return "credentials " + strip_comment(match.group("value")).strip("\"'")
    return fallback


def migrate(text, filename="<stdin>"):
    """Returns the migrated text and the warnings."""
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
        trailing_newline = False
    else:
        trailing_newline = True
    warnings = []
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        match = AZURE_KEY.match(line.rstrip("\n"))
        if not match:
            out.append(line)
            i += 1
            continue
        rest = strip_comment(match.group("rest"))
        if rest.startswith("{"):
            if any(key in line for key in OLD_KEYS):
                warnings.append(f"{filename}:{i + 1}: azure: entry in flow style; migrate it by hand")
            out.append(line)
            i += 1
            continue
        if rest:
            out.append(line)
            i += 1
            continue
        key_indent = len(match.group("indent")) + len(match.group("dash") or "")
        start = i + 1
        j = start
        while j < len(lines) and is_blank_or_comment(lines[j]):
            j += 1
        if j == len(lines) or indent_of(lines[j]) <= key_indent:
            out.append(line)
            i += 1
            continue
        child_indent = indent_of(lines[j])
        end = j
        while end < len(lines) and (is_blank_or_comment(lines[end]) or indent_of(lines[end]) >= child_indent):
            end += 1
        while end > start and is_blank_or_comment(lines[end - 1]):
            end -= 1
        name = entry_name(lines, start, end, child_indent, f"{filename}:{i + 1}")
        out.append(line)
        out.extend(migrate_entry(lines, start, child_indent, end, name, warnings))
        i = end
    result = "".join(out)
    if not trailing_newline and result.endswith("\n"):
        result = result[:-1]
    return result, warnings


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("files", nargs="*", help="YAML files; standard input if none")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--in-place", action="store_true", help="rewrite the files instead of printing them")
    mode.add_argument("--check", action="store_true", help="only report whether anything would change")
    args = parser.parse_args()

    changed = False
    sources = args.files or ["-"]
    if args.in_place and not args.files:
        parser.error("--in-place needs files")
    for source in sources:
        if source == "-":
            text = sys.stdin.read()
        else:
            with open(source, encoding="utf-8") as f:
                text = f.read()
        migrated, warnings = migrate(text, "<stdin>" if source == "-" else source)
        for warning in warnings:
            print(f"warning: {warning}", file=sys.stderr)
        if migrated != text:
            changed = True
        if args.check:
            if migrated != text:
                print(f"{source}: needs migrating", file=sys.stderr)
        elif args.in_place:
            if migrated != text:
                with open(source, "w", encoding="utf-8") as f:
                    f.write(migrated)
                print(f"{source}: migrated", file=sys.stderr)
        else:
            sys.stdout.write(migrated)
    return 1 if args.check and changed else 0


if __name__ == "__main__":
    sys.exit(main())
