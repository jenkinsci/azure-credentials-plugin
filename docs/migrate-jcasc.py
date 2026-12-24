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
`azure:` entries of a `credentials:` sequence are changed, and only those written as block mappings (one setting
per line); the contents of block scalars (`|`, `>`) are left alone. Entries that it cannot rewrite safely, such as
those in flow style (`azure: {id: ..., clientSecret: ...}`), those with merge keys or with anchors, aliases or tags
on the old settings, and aliases or merge keys whose anchors set the old settings, are reported and left alone.
Running it on migrated YAML changes nothing.

Usage:
    python3 migrate-jcasc.py jenkins.yaml > jenkins.migrated.yaml
    python3 migrate-jcasc.py --in-place jenkins.yaml other.yaml
    python3 migrate-jcasc.py --check jenkins.yaml     # exit status 1 if anything would change or needs checking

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

EMPTY = ("", "''", '""', "~", "null", "Null", "NULL")

KEY = re.compile(r"^(?P<indent>\s*)(?P<quote>[\"']?)(?P<key>[A-Za-z0-9_]+)(?P=quote)\s*:(?:\s+|$)(?P<value>.*)$")
MERGE_KEY = re.compile(r"^\s*<<\s*:(?:\s+|$)(?P<value>.*)$")
# a key at the start of what is left of a block line: quoted, or plain up to ": "
NODE_KEY = re.compile(r"(?P<key>\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'|(?:[^\s#'\"\[\]{},&!*|>%@`-]|-(?=\S))[^:#]*?)"
                      r"\s*:(?=\s|$)")
PROPERTY = re.compile(r"(?P<property>&(?P<anchor>[^\s,\[\]{}]+)|![^\s,\[\]{}]*)(?:\s+|$)")
# an alias where a node starts, not a * inside a scalar
ALIAS = re.compile(r"(?:^|(?<=[\s,\[{]))\*(?P<name>[^\s,\[\]{}]+)", re.M)
BLOCK_SCALAR_HEADER = re.compile(r"[|>](?:(?P<first>[1-9])[+-]?|[+-]?(?P<last>[1-9])?)(?:\s|$)")


def key_anywhere(keys, plain_followed_by):
    """
    A key in block or flow style. A quoted key may be followed by its value without a space, as in JSON
    ({"id":"sp"}); a plain key needs one of the given characters, or the end of the line, after its colon.
    """
    names = "|".join(keys)
    return re.compile(rf"(?:^|[\s{{,\[])(?:\"(?:{names})\"\s*:|'(?:{names})'\s*:"
                      rf"|(?:{names})\s*:(?={plain_followed_by}|$))", re.M)


# an old setting, but not the clientSecret: {secret: ...} of authentication in flow style
OLD_KEY_ANYWHERE = re.compile(key_anywhere(OLD_KEYS, r"[\s,}]").pattern + r"(?!\s*\{)", re.M)
AZURE_KEY_ANYWHERE = key_anywhere(["azure"], r"[\s,{]")
CREDENTIALS_KEY_ANYWHERE = key_anywhere(["credentials"], r"[\s,\[]")


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def is_blank_or_comment(line):
    stripped = line.strip()
    return stripped == "" or stripped.startswith("#")


def strip_comment(value):
    """The scalar of a value without a trailing comment."""
    value = value.strip()
    if value.startswith("#"):
        return ""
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


def has_old_settings(text):
    """Whether YAML text, in block or flow style, has old settings outside an authentication: setting."""
    lines = text.splitlines(keepends=True)
    kept = []
    i = 0
    while i < len(lines):
        match = KEY.match(lines[i])
        if match and match.group("key") == "authentication" and not strip_comment(match.group("value")):
            indent = indent_of(lines[i])
            i += 1
            while i < len(lines) and (is_blank_or_comment(lines[i]) or indent_of(lines[i]) > indent):
                i += 1
            continue
        kept.append(lines[i])
        i += 1
    return OLD_KEY_ANYWHERE.search("".join(kept)) is not None


def uses_variable(value):
    return "${" in value


def unquote(key):
    if len(key) >= 2 and key[0] == key[-1] and key[0] in ("'", '"'):
        return key[1:-1]
    return key


class Setting:
    def __init__(self, index, key, value, lines):
        self.index = index  # where its first line is
        self.key = key
        self.value = value  # the text after "key:" on its line
        self.lines = lines  # the line itself and any continuation lines

    def is_empty(self):
        """Whether the complete scalar, continuation lines included, is empty."""
        first = strip_comment(self.value)
        if first[:1] in ("|", ">"):
            return not any(line.strip() for line in self.lines[1:])
        parts = [first] + [strip_comment(line) for line in self.lines[1:] if not is_blank_or_comment(line)]
        parts = [part for part in parts if part]
        return not parts or (len(parts) == 1 and parts[0] in EMPTY)

    def text(self):
        return self.value + "".join(self.lines[1:])

    def has_properties(self):
        """Whether the value is an alias or has an anchor or a tag."""
        first = strip_comment(self.value)
        if not first:
            first = next((line.strip() for line in self.lines[1:] if not is_blank_or_comment(line)), "")
        return first[:1] in ("&", "!", "*")


class Document:
    """What the migration has seen of the current YAML document: its anchors."""

    def __init__(self, lines):
        self.lines = lines
        self.anchors = {}  # name: (index of its line, column of the node that owns it, rest of its line)
        self.migrated = set()  # anchors of azure: entries that were migrated

    def anchored_text(self, name):
        """The text of the node with the given anchor, or None if there is no such anchor."""
        if name not in self.anchors:
            return None
        index, column, rest = self.anchors[name]
        text = [rest + "\n"]
        for line in self.lines[index + 1:]:
            if not is_blank_or_comment(line) and indent_of(line) <= column:
                break
            text.append(line)
        return "".join(text)

    def anchor_problem(self, anchor, seen):
        """Why the node with the given anchor, or a node it refers to, may still have old settings, or None."""
        if anchor in self.migrated or anchor in seen:
            return None
        seen.add(anchor)
        text = self.anchored_text(anchor)
        if text is None:
            return f"*{anchor}, whose anchor was not found; check it by hand"
        if has_old_settings(text):
            return f"*{anchor}, which sets {' or '.join(OLD_KEYS)}; migrate it by hand"
        for alias in ALIAS.finditer(text):
            problem = self.anchor_problem(alias.group("name"), seen)
            if problem:
                return f"*{anchor}, which refers to {problem}"
        return None

    def check_aliases(self, value, name, what, warnings):
        """Warns about aliases in the value whose nodes, or the nodes they refer to, still have the old settings."""
        for alias in ALIAS.finditer(value):
            problem = self.anchor_problem(alias.group("name"), set())
            if problem:
                warnings.append(f"{name}: {what} {problem}")


def block_scalar_end(lines, index, end, parent_indent, header):
    """
    The index after the content of the block scalar whose header is on lines[index]. Its trailing blank lines are
    content only if it keeps them (|+, >+).
    """
    match = BLOCK_SCALAR_HEADER.match(header)
    digit = match and (match.group("first") or match.group("last"))
    keep = bool(match) and "+" in match.group(0)
    content_indent = parent_indent + int(digit) if digit else None
    j = index + 1
    content_end = j
    while j < end:
        if lines[j].strip():
            if content_indent is None:
                if indent_of(lines[j]) <= parent_indent:
                    break
                content_indent = indent_of(lines[j])
            elif indent_of(lines[j]) < content_indent:
                break
            content_end = j + 1
        j += 1
    return j if keep else content_end


def scalar_lines(lines, start, end):
    """
    The indices of the lines in lines[start:end] that continue a scalar or flow collection of an earlier line: the
    content of block scalars, where # does not start a comment, and quoted scalars and flow collections over several
    lines, where nothing is a key.
    """
    inner = set()
    i = start
    while i < end:
        if is_blank_or_comment(lines[i]):
            i += 1
            continue
        text = lines[i].rstrip("\n")
        nodes, _, value_column = parse_line(text)
        value = strip_comment(text[value_column:])
        last = i
        if value[:1] in ("|", ">"):
            column = nodes[-1][0] if nodes else indent_of(text)
            last = block_scalar_end(lines, i, end, column, value) - 1
        elif value[:1] in ("{", "[", "'", '"'):
            flow_end, _ = end_of_flow(lines, i, value_column)
            last = end - 1 if flow_end is None else min(flow_end, end - 1)
        inner.update(range(i + 1, last + 1))
        i = last + 1
    return inner


def trailing_end(lines, start, end, inner):
    """The end of lines[start:end] without its trailing blank lines and comments, other than scalar content."""
    while end > start and end - 1 not in inner and is_blank_or_comment(lines[end - 1]):
        end -= 1
    return end


def migrate_entry(lines, start, child_indent, end, name, warnings, document, inner):
    """
    Rewrites the settings of one azure: entry, lines[start:end] being its children and inner the lines that continue
    a scalar. Returns the new lines, and whether the entry has no old settings left.
    """
    settings = {}
    first = None
    keys_at_child_level = []
    merges = []
    unsafe = []
    i = start
    while i < end:
        line = lines[i]
        if i in inner or is_blank_or_comment(line) or indent_of(line) != child_indent:
            i += 1
            continue
        j = i + 1
        while j < end and (j in inner or is_blank_or_comment(lines[j]) or indent_of(lines[j]) > child_indent):
            j += 1
        # leave trailing blank lines and comments where they are
        j = trailing_end(lines, i + 1, j, inner)
        merge = MERGE_KEY.match(line)
        match = KEY.match(line)
        if merge:
            merges.append(merge.group("value") + "".join(lines[i + 1:j]))
        elif match:
            key = match.group("key")
            keys_at_child_level.append(key)
            if key in OLD_KEYS:
                settings[key] = Setting(i, key, match.group("value"), lines[i:j])
                if settings[key].has_properties():
                    unsafe.append(f"{name}: {key} is an alias or has an anchor or a tag; migrate it by hand")
                if first is None:
                    first = i
        elif line.lstrip()[:1] in ("&", "!") and has_old_settings(line):
            unsafe.append(f"{name}: an old setting has an anchor or a tag; migrate it by hand")
        i = j

    merge_warnings = []
    for merge in merges:
        document.check_aliases(merge, name, "merges", merge_warnings)
    warnings.extend(merge_warnings)
    if not settings and not unsafe:
        return lines[start:end], not merge_warnings
    if "authentication" in keys_at_child_level:
        warnings.append(f"{name}: has both 'authentication' and {', '.join(settings)}; left unchanged")
        return lines[start:end], False
    if merges and settings:
        unsafe.append(f"{name}: has a merge key (<<) and {', '.join(settings)}; migrate it by hand")
    if unsafe:
        warnings.extend(unsafe)
        return lines[start:end], False

    secret = settings.get("clientSecret")
    certificate = settings.get("certificateId")
    id_token = settings.get("idTokenCredentialsId")
    if secret and not secret.is_empty():
        chosen = secret
    elif certificate and not certificate.is_empty():
        chosen = certificate
    elif id_token and not id_token.is_empty():
        chosen = id_token
    else:
        chosen = secret
    if chosen is None:
        # Only empty certificate or ID token settings: older versions used an empty client secret
        warnings.append(f"{name}: no client secret, certificate or ID token; it authenticates with an empty "
                        f"client secret, as before")
    for setting in settings.values():
        if setting is chosen or setting.is_empty():
            continue
        warnings.append(f"{name}: dropped {setting.key}, which was not used because "
                        f"{chosen.key} takes precedence")
        if uses_variable(chosen.text()):
            warnings.append(f"{name}: {chosen.key} is a variable; if it was empty at runtime, {setting.key} "
                            f"was used instead, so check which one you need")

    prefix = " " * child_indent
    replacement = []
    if chosen is not None:
        symbol, field = KINDS[chosen.key]
        replacement.append(f"{prefix}authentication:\n")
        replacement.append(f"{prefix}  {symbol}:\n")
        replacement.append(f"{prefix}    {field}:{' ' if chosen.value else ''}{chosen.value.rstrip()}\n")
        # continuation lines of the value move along with it, four columns further in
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
    return result, True


def entry_name(lines, start, end, child_indent, fallback, inner):
    for i in range(start, end):
        match = KEY.match(lines[i])
        if match and i not in inner and indent_of(lines[i]) == child_indent and match.group("key") == "id":
            return "credentials " + strip_comment(match.group("value")).strip("\"'")
    return fallback


def parse_line(text):
    """
    Splits a line of block YAML into its nodes, the "- " of sequence items and a "key:", each as (column, key or
    None), and the anchors on it, each as (name, column of the node it belongs to). Returns them and the column
    where the value starts.
    """
    pos = indent_of(text)
    nodes = []
    anchors = []
    while pos < len(text):
        if text[pos] == "-" and text[pos + 1:pos + 2] in ("", " ", "\t") and not any(k for _, k in nodes):
            nodes.append((pos, None))
            pos = len(text) - len(text[pos + 1:].lstrip())
            continue
        prop = PROPERTY.match(text, pos)
        if prop:
            if prop.group("anchor"):
                anchors.append((prop.group("anchor"), nodes[-1][0] if nodes else pos - 1))
            pos = prop.end()
            continue
        if not any(k for _, k in nodes):
            key = NODE_KEY.match(text, pos)
            if key:
                nodes.append((pos, unquote(key.group("key"))))
                pos = len(text) - len(text[key.end():].lstrip())
                continue
        break
    return nodes, anchors, pos


def end_of_flow(lines, index, column):
    """
    The index of the line where the flow collection or quoted scalar that starts at lines[index][column] ends, and
    its text, or None and the rest of the file if it does not end.
    """
    depth = 0
    quote = None
    text = []
    i, pos = index, column
    while i < len(lines):
        line = lines[i].rstrip("\n")
        begin = pos
        while pos < len(line):
            c = line[pos]
            if quote:
                if quote == '"' and c == "\\":
                    pos += 2
                    continue
                if c == quote:
                    if quote == "'" and line[pos + 1:pos + 2] == "'":
                        pos += 2
                        continue
                    quote = None
                    if depth == 0:
                        text.append(line[begin:pos + 1])
                        return i, "\n".join(text)
            elif c in ("'", '"') and (pos == begin == column or line[pos - 1:pos] in ("", " ", "\t", "{", "[", ",",
                                                                                        ":")):
                quote = c
            elif c == "#" and line[pos - 1:pos] in ("", " ", "\t"):
                break
            elif c in ("{", "["):
                depth += 1
            elif c in ("}", "]"):
                depth -= 1
                if depth == 0:
                    text.append(line[begin:pos + 1])
                    return i, "\n".join(text)
            pos += 1
        text.append(line[begin:])
        i += 1
        pos = 0
    return None, "\n".join(text)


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
    document = Document(lines)
    stack = []  # the enclosing nodes, as (column, key or None for a sequence item)
    i = 0
    while i < len(lines):
        line = lines[i]
        text = line.rstrip("\n")
        if is_blank_or_comment(line):
            out.append(line)
            i += 1
            continue
        if re.match(r"^(---|\.\.\.)(\s|$)", text):
            document = Document(lines)
            stack = []
            out.append(line)
            i += 1
            continue
        if text.startswith("%"):
            out.append(line)
            i += 1
            continue
        nodes, anchors, value_column = parse_line(text)
        if nodes:
            column, key = nodes[0]
            while stack and (stack[-1][0] > column
                             or stack[-1][0] == column and not (key is None and stack[-1][1] is not None)):
                stack.pop()
            stack.extend(nodes)
        for anchor, column in anchors:
            document.anchors[anchor] = (i, column, text[value_column:])
        value = strip_comment(text[value_column:])
        is_entry = (len(stack) >= 3 and stack[-1][1] == "azure" and stack[-2][1] is None
                    and stack[-3][1] == "credentials" and nodes and nodes[-1][1] == "azure")
        name = f"{filename}:{i + 1}"

        if value[:1] in ("{", "[", "'", '"'):
            end, flow = end_of_flow(lines, i, value_column)
            if end is None:
                what = "flow collection" if value[0] in ("{", "[") else "quoted scalar"
                warnings.append(f"{name}: the {what} that starts here does not end; the rest of the file was not "
                                f"checked")
                end = len(lines) - 1
            elif value[0] in ("{", "[") and has_old_settings(flow):
                in_credentials = any(k == "credentials" for _, k in stack) or CREDENTIALS_KEY_ANYWHERE.search(flow)
                if is_entry or in_credentials and AZURE_KEY_ANYWHERE.search(flow):
                    warnings.append(f"{name}: azure: entry in flow style; migrate it by hand")
            out.extend(lines[i:end + 1])
            i = end + 1
            continue
        if value[:1] in ("|", ">"):
            column = stack[-1][0] if nodes else indent_of(line)
            out.append(line)
            i += 1
            while i < len(lines) and (lines[i].strip() == "" or indent_of(lines[i]) > column):
                out.append(lines[i])
                i += 1
            continue
        if not is_entry:
            out.append(line)
            i += 1
            continue
        if value.startswith("*"):
            document.check_aliases(value, name, "is an alias of", warnings)
            out.append(line)
            i += 1
            continue
        if value:
            out.append(line)
            i += 1
            continue
        key_indent = stack[-1][0]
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
        inner = scalar_lines(lines, start, end)
        end = trailing_end(lines, start, end, inner)
        name = entry_name(lines, start, end, child_indent, name, inner)
        out.append(line)
        entry, migrated = migrate_entry(lines, start, child_indent, end, name, warnings, document, inner)
        out.extend(entry)
        if migrated:
            document.migrated.update(anchor for anchor, _ in anchors)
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
    mode.add_argument("--check", action="store_true",
                      help="only report whether anything would change or needs checking by hand")
    args = parser.parse_args()

    changed = False
    warned = False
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
        if warnings:
            warned = True
        if args.check:
            if migrated != text:
                print(f"{source}: needs migrating", file=sys.stderr)
            elif warnings:
                print(f"{source}: needs checking by hand", file=sys.stderr)
        elif args.in_place:
            if migrated != text:
                with open(source, "w", encoding="utf-8") as f:
                    f.write(migrated)
                print(f"{source}: migrated", file=sys.stderr)
        else:
            sys.stdout.write(migrated)
    return 1 if args.check and (changed or warned) else 0


if __name__ == "__main__":
    sys.exit(main())
