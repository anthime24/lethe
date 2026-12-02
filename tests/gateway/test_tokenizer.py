# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests du tokeniseur : détecteurs par catégorie, remplacement par placeholders du vault."""

import re
import time

import pytest

from lethe.gateway.tokenizer import (
    PLACEHOLDER_ANY_RE,
    PLACEHOLDER_RE,
    Detection,
    detect,
    find_placeholders,
    register_credentials,
    tokenize,
)
from lethe.gateway.vault import Category, PrivacyVault


def test_tokenize_ipv4_and_url():
    v = PrivacyVault("s1")
    out = tokenize("curl http://10.0.0.5/admin", v)
    assert "10.0.0.5" not in out and re.search(r"URL_\d{3,}", out)


def test_tokenize_ipv6_compressed():            # forme compressée ::
    v = PrivacyVault("s1")
    out = tokenize("ping fe80::1", v)
    assert "fe80::1" not in out


def test_email_and_domain_detected():
    v = PrivacyVault("s1")
    out = tokenize("mail admin@corp.local on corp.local", v)
    assert "admin@corp.local" not in out and "corp.local" not in out


def test_user_cred_not_autodetected():
    v = PrivacyVault("s1")
    assert tokenize("login admin password P@ss", v) == "login admin password P@ss"


def test_register_credentials_explicit():
    v = PrivacyVault("s1")
    out = register_credentials("admin:P@ss123", v)
    assert "admin" not in out and "P@ss123" not in out


# --- Expressions de placeholders -------------------------------------------------------------


def test_placeholder_regexes_cover_every_category():
    for category in Category:
        placeholder = f"{category.value}_001"
        assert PLACEHOLDER_RE.fullmatch(placeholder)
        assert PLACEHOLDER_ANY_RE.fullmatch(placeholder)


def test_placeholder_needs_at_least_three_digits():
    assert PLACEHOLDER_RE.search("CRED_01") is None
    assert PLACEHOLDER_ANY_RE.search("CRED_01") is None
    assert PLACEHOLDER_RE.fullmatch("CRED_1000")


def test_placeholder_re_has_left_word_boundary_but_any_re_does_not():
    assert PLACEHOLDER_RE.search("mysql -pCRED_001") is None
    glued = PLACEHOLDER_ANY_RE.search("mysql -pCRED_001")
    assert glued is not None and glued.group() == "CRED_001"
    assert PLACEHOLDER_RE.search("mysql -p CRED_001")


def test_find_placeholders_keeps_order_and_sees_glued_ones():
    text = "a IP_PRIVATE_001 -pCRED_002 (URL_003) IP_PRIVATE_001 CRED_01"
    assert find_placeholders(text) == ["IP_PRIVATE_001", "CRED_002", "URL_003", "IP_PRIVATE_001"]
    assert find_placeholders("rien ici") == []


# --- IPv4 ------------------------------------------------------------------------------------


def _categories(out: str, vault: PrivacyVault) -> list[Category | None]:
    return [vault.category_of(ph) for ph in find_placeholders(out)]


def test_ipv4_private_and_public_categories():
    v = PrivacyVault("s1")
    out = tokenize("10.0.0.5 172.16.3.4 192.168.1.1 8.8.8.8", v)
    assert _categories(out, v) == [
        Category.IP_PRIVATE,
        Category.IP_PRIVATE,
        Category.IP_PRIVATE,
        Category.IP_PUBLIC,
    ]


def test_ipv4_with_port_cidr_and_trailing_dot():
    v = PrivacyVault("s1")
    out = tokenize("10.0.0.5:8080 10.0.0.0/24 up at 10.0.0.9.", v)
    assert not re.search(r"\d+\.\d+\.\d+\.\d+", out)
    assert re.fullmatch(
        r"IP_PRIVATE_001:8080 IP_PRIVATE_002/24 up at IP_PRIVATE_003\.", out
    )


@pytest.mark.parametrize(
    "text",
    ["999.1.1.1", "1.2.3", "1.2.3.4.5", "Chrome/120.0.6099.109", "256.256.256.256", "10.0.0.5678"],
)
def test_ipv4_lookalikes_untouched(text):
    v = PrivacyVault("s1")
    assert tokenize(f"ua {text} end", v) == f"ua {text} end"


# --- IPv6 ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    [
        "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        "2001:db8:85a3::8a2e:370:7334",
        "2001:db8::1",
        "::1",
        "fe80::1",
        "fe80::1%eth0",
        "fe80::a00:27ff:fe4e:66a1%2",
        "::ffff:192.168.1.10",
        "64:ff9b::192.0.2.33",
        "FE80::ABCD",
    ],
)
def test_ipv6_forms_detected(address):
    v = PrivacyVault("s1")
    out = tokenize(f"host {address} up", v)
    assert address not in out
    assert re.fullmatch(r"host IP_(PRIVATE|PUBLIC)_\d{3,} up", out)
    assert v.rehydrate(find_placeholders(out)[0]) == address


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("[2001:db8::1]:8080", "[IP_PRIVATE_001]:8080"),
        ("fe80::1/64", "IP_PRIVATE_001/64"),
        ("addr:fe80::1", "addr:IP_PRIVATE_001"),
        ("ping fe80::1.", "ping IP_PRIVATE_001."),
        ("fe80::1: unreachable", "IP_PRIVATE_001: unreachable"),
        ("(::1)", "(IP_PRIVATE_001)"),
        ("x:::1", "x:IP_PRIVATE_001"),
        ("nc -hfe80::1 -o::1", "nc -hIP_PRIVATE_001 -oIP_PRIVATE_002"),
    ],
)
def test_ipv6_in_context(text, expected):
    v = PrivacyVault("s1")
    assert tokenize(text, v) == expected


def test_ipv6_categories_private_public_and_mapped():
    v = PrivacyVault("s1")
    out = tokenize("fe80::1 2001:4860:4860::8888 ::ffff:10.0.0.5 ::ffff:8.8.8.8", v)
    assert _categories(out, v) == [
        Category.IP_PRIVATE,
        Category.IP_PUBLIC,
        Category.IP_PRIVATE,
        Category.IP_PUBLIC,
    ]


def test_ipv4_mapped_is_one_token_not_split():
    v = PrivacyVault("s1")
    assert tokenize("::ffff:10.0.0.5", v) == "IP_PRIVATE_001"


@pytest.mark.parametrize(
    "text",
    [
        "std::vector<int> v;",
        "Foo::bar() and Cache::DB",
        "std::cout << x",
        "at 12:30:45 today",
        "mac 00:11:22:33:44:55 seen",
        "1:2:3:4:5:6:7:8:9",
        "ratio 3:1 and a:b",
        "use ::",
        "ssh -p 22 host:22",
    ],
)
def test_ipv6_lookalikes_untouched(text):
    v = PrivacyVault("s1")
    assert tokenize(text, v) == text


# --- Domaines --------------------------------------------------------------------------------


def test_domain_subdomain_with_trailing_dot():
    v = PrivacyVault("s1")
    out = tokenize("resolve dc01.corp.local.", v)
    assert out == "resolve DOMAIN_001."
    assert v.rehydrate("DOMAIN_001") == "dc01.corp.local"


def test_domain_srv_record_and_nip_io():
    v = PrivacyVault("s1")
    out = tokenize("_ldap._tcp.corp.local and 10.0.0.5.nip.io", v)
    assert "corp.local" not in out and "_ldap" not in out and "10.0.0.5" not in out


@pytest.mark.parametrize(
    "text",
    [
        "cat config.php report.txt scan.xml data.json index.html",
        "Apache/2.4.49 nginx 1.18.0 v1.2 OpenSSH_8.9p1",
        "e.g. i.e. etc. No.1",
    ],
)
def test_domain_lookalikes_untouched(text):
    v = PrivacyVault("s1")
    assert tokenize(text, v) == text


def test_values_glued_to_a_short_flag_are_detected():
    v = PrivacyVault("s1")
    assert tokenize("mysql -hdb.corp.local -uroot", v) == "mysql -hDOMAIN_001 -uroot"
    assert tokenize("curl -Uhttp://corp.local/x", v) == "curl -UURL_001"
    assert tokenize("mail -ra@corp.local", v) == "mail -rEMAIL_001"
    assert tokenize("-hcorp.local", v) == "-hDOMAIN_002"


# --- URL / e-mail ----------------------------------------------------------------------------


def test_url_with_userinfo_query_and_fragment_is_one_token():
    v = PrivacyVault("s1")
    out = tokenize("curl 'https://u@corp.local:8443/a/b?x=1&y=10.0.0.5#f'", v)
    assert out == "curl 'URL_001'"
    assert v.rehydrate("URL_001") == "https://u@corp.local:8443/a/b?x=1&y=10.0.0.5#f"


def test_url_trailing_punctuation_is_left_outside():
    v = PrivacyVault("s1")
    assert tokenize("(see http://10.0.0.5/x).", v) == "(see URL_001)."


@pytest.mark.parametrize(
    "url",
    ["ssh://root@10.0.0.5", "smb://dc01/share", "http://[fe80::1]:8080/", "file:///etc/passwd"],
)
def test_url_other_schemes_and_ipv6_literal(url):
    v = PrivacyVault("s1")
    assert tokenize(f"open {url} now", v) == "open URL_001 now"


def test_email_wins_over_its_domain():
    v = PrivacyVault("s1")
    assert tokenize("admin@corp.local", v) == "EMAIL_001"
    assert v.category_of("DOMAIN_001") is None


# --- Chemins ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "/home/anto/Documents/clinique/",
        "~/.ssh/id_rsa",
        "/var/www/html/index.php",
        "C:\\Users\\admin\\Desktop\\notes.txt",
    ],
)
def test_path_detected(path):
    v = PrivacyVault("s1")
    out = tokenize(f"cat {path}", v)
    assert out == "cat PATH_001"
    assert v.rehydrate("PATH_001") == path


def test_path_glued_to_short_flag_and_option_value():
    v = PrivacyVault("s1")
    out = tokenize("gcc -I/usr/include/x --out=/tmp/build/o.txt", v)
    assert out == "gcc -IPATH_001 --out=PATH_002"


def test_path_trailing_punctuation_is_left_outside():
    v = PrivacyVault("s1")
    assert tokenize("see /var/log/auth.log.", v) == "see PATH_001."
    assert tokenize("(C:\\Users\\bob\\x.txt), [/etc/passwd];", v) == "(PATH_002), [PATH_003];"


def test_path_absorbs_embedded_ip_or_domain():
    v = PrivacyVault("s1")
    out = tokenize("ls /srv/10.0.0.5/corp.local/x", v)
    assert out == "ls PATH_001"
    assert v.category_of("IP_PRIVATE_001") is None


@pytest.mark.parametrize(
    "text",
    [
        "TCP/IP and/or text/html",
        "on 2026/11/12 via HTTP/1.1",
        "Server: Apache/2.4.49 (Unix)",
        "a / b",
        "found /admin (Status: 200)",
        "output in ./results/scan and ../up/dir",
    ],
)
def test_path_lookalikes_untouched(text):
    v = PrivacyVault("s1")
    assert tokenize(text, v) == text


# --- Propriétés générales --------------------------------------------------------------------

MIXED = (
    "nmap -sV 10.0.0.5 fe80::1%eth0 -oX /tmp/scan.xml; curl http://corp.local/a?b=8.8.8.8 "
    "mail admin@corp.local host dc01.corp.local"
)


def test_same_value_same_placeholder():
    v = PrivacyVault("s1")
    out = tokenize("10.0.0.5 then 10.0.0.5 and 10.0.0.6", v)
    assert out == "IP_PRIVATE_001 then IP_PRIVATE_001 and IP_PRIVATE_002"
    assert tokenize("again 10.0.0.5", v) == "again IP_PRIVATE_001"


def test_tokenize_leaves_no_detectable_value_and_is_idempotent():
    v = PrivacyVault("s1")
    out = tokenize(MIXED, v)
    assert detect(out) == []
    assert tokenize(out, v) == out


def test_tokenize_roundtrips_through_the_vault():
    v = PrivacyVault("s1")
    out = tokenize(MIXED, v)
    assert out != MIXED
    assert PLACEHOLDER_RE.sub(lambda m: v.rehydrate(m.group()) or m.group(), out) == MIXED


def test_tokenize_never_emits_user_or_cred():
    v = PrivacyVault("s1")
    out = tokenize(MIXED + " admin:P@ss123 password=hunter2", v)
    emitted = set(_categories(out, v))
    assert emitted and not emitted & {Category.USER, Category.CRED, Category.HOST_INTERNAL}


def test_existing_placeholders_are_never_rewritten():
    v = PrivacyVault("s1")
    text = "curl http://HOST_INTERNAL_001/x -pCRED_001 IP_PRIVATE_001:8080"
    assert tokenize(text, v) == text
    assert tokenize("HOST_INTERNAL_001.corp.local", v) == "HOST_INTERNAL_001.DOMAIN_001"


def test_tokenize_empty_and_plain_text():
    v = PrivacyVault("s1")
    assert tokenize("", v) == ""
    assert tokenize("rien de sensible ici, 42 ports", v) == "rien de sensible ici, 42 ports"
    assert v.known_fingerprints() == set()


def test_tokenize_fails_closed_on_purged_vault():
    v = PrivacyVault("s1")
    v.purge()
    with pytest.raises(RuntimeError):
        tokenize("10.0.0.5", v)


def test_detect_returns_ordered_non_overlapping_detections_without_a_vault():
    text = "see http://10.0.0.5/x and 10.0.0.9 in /etc/passwd"
    found = detect(text)
    assert [d.category for d in found] == [
        Category.URL,
        Category.IP_PRIVATE,
        Category.PATH,
    ]
    assert all(isinstance(d, Detection) and text[d.start : d.end] == d.value for d in found)
    assert [d.value for d in found] == ["http://10.0.0.5/x", "10.0.0.9", "/etc/passwd"]
    assert all(a.end <= b.start for a, b in zip(found, found[1:]))


# --- register_credentials --------------------------------------------------------------------


def test_register_credentials_registers_user_and_cred():
    v = PrivacyVault("s1")
    assert register_credentials("admin:P@ss123", v) == "USER_001:CRED_001"
    assert v.category_of("USER_001") is Category.USER
    assert v.category_of("CRED_001") is Category.CRED
    assert v.rehydrate("USER_001") == "admin"
    assert v.rehydrate("CRED_001") is None
    assert v.rehydrate("CRED_001", allow_secret=True) == "P@ss123"


def test_register_credentials_url_userinfo_with_at_in_password():
    v = PrivacyVault("s1")
    out = register_credentials("curl http://admin:P@ss123@10.0.0.5/x", v)
    assert out == "curl http://USER_001:CRED_001@10.0.0.5/x"
    assert tokenize(out, v) == "curl http://USER_001:CRED_001@URL_001"
    assert v.rehydrate("URL_001") == "10.0.0.5/x"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("tool --password=hunter2 run", "tool --password=CRED_001 run"),
        ("tool --password hunter2 run", "tool --password CRED_001 run"),
        ("tool -pass hunter2 run", "tool -pass CRED_001 run"),
        ("pwd=hunter2;", "pwd=CRED_001;"),
        ('password: "correct horse"', 'password: "CRED_001"'),
        ("token = abc.def-123", "token = CRED_001"),
        ("--username=bob --user alice", "--username=USER_001 --user USER_002"),
        ("login: bob", "login: USER_001"),
    ],
)
def test_register_credentials_option_forms(text, expected):
    v = PrivacyVault("s1")
    assert register_credentials(text, v) == expected


def test_register_credentials_bare_pair_host_suffix_is_split_only_when_unambiguous():
    out = register_credentials("psexec corp/admin:P@ss123@10.0.0.5", PrivacyVault("s1"))
    assert out == "psexec USER_001:CRED_001@10.0.0.5"
    out = register_credentials("ssh bob:S3cret@db01.corp.local:22", PrivacyVault("s2"))
    assert out == "ssh USER_001:CRED_001@db01.corp.local:22"
    v = PrivacyVault("s3")
    # ``@ss.word1`` n'est pas un hôte : tout reste dans le mot de passe, rien ne fuit.
    assert register_credentials("admin:P@ss.word1", v) == "USER_001:CRED_001"
    assert v.rehydrate("CRED_001", allow_secret=True) == "P@ss.word1"


def test_register_credentials_replaces_every_occurrence_of_a_registered_value():
    v = PrivacyVault("s1")
    out = register_credentials(
        "creds admin:P@ss123 ; ssh admin@box with P@ss123 as administrator", v
    )
    assert out == "creds USER_001:CRED_001 ; ssh USER_001@box with CRED_001 as administrator"


def test_register_credentials_same_value_same_placeholder_and_cred_stays_secret():
    v = PrivacyVault("s1")
    out = register_credentials("a1:hunter2 b2:hunter2", v)
    assert out == "USER_001:CRED_001 USER_002:CRED_001"
    assert v.rehydrate("CRED_001") is None


def test_register_credentials_user_equal_to_password_is_still_secret():
    v = PrivacyVault("s1")
    out = register_credentials("admin:admin", v)
    assert "admin" not in out
    assert v.rehydrate(find_placeholders(out)[0]) is None


@pytest.mark.parametrize(
    "text",
    [
        "nmap localhost:8080 10.0.0.5:443 host.corp.local:22 Host:10.0.0.5:80",
        "http://example.com/x Host: example.com",
        "C:\\Windows\\System32 and fe80::1 at 12:30:45",
        "login admin password P@ss",
        "--password= --user",
        "rien",
        "",
    ],
)
def test_register_credentials_leaves_non_credentials_alone(text):
    v = PrivacyVault("s1")
    assert register_credentials(text, v) == text
    assert v.known_fingerprints() == set()


def test_register_credentials_never_registers_a_placeholder_as_a_value():
    v = PrivacyVault("s1")
    text = "mysql --password CRED_001 --user USER_001"
    assert register_credentials(text, v) == text
    assert v.known_fingerprints() == set()


def test_register_credentials_does_not_touch_other_categories():
    v = PrivacyVault("s1")
    out = register_credentials("scan 10.0.0.5 as admin:P@ss123", v)
    assert out == "scan 10.0.0.5 as USER_001:CRED_001"
    assert tokenize(out, v) == "scan IP_PRIVATE_001 as USER_001:CRED_001"


def test_register_credentials_replaces_value_glued_to_a_short_flag():
    v = PrivacyVault("s1")
    out = register_credentials("export DB_PASSWORD=hunter2; mysql -uroot -phunter2 -h db", v)
    assert out == "export DB_PASSWORD=CRED_001; mysql -uroot -pCRED_001 -h db"
    out = register_credentials("ssh admin:pw12345 and -uadmin x", PrivacyVault("s2"))
    assert out == "ssh USER_001:CRED_001 and -uUSER_001 x"


# --- Robustesse : pas de coût quadratique sur des entrées pathologiques ----------------------

PATHOLOGICAL = {
    "colons": ":" * 200_000,
    "dotted labels": ("a." * 5_000 + " ") * 20,
    "hex run": "deadbeef" * 25_000,
    "hex and colons": ("dead:" * 1_000 + " ") * 40,
    "slashes": "/" * 200_000,
    "at signs": "a@" * 100_000,
    "scheme": "http://" * 30_000,
    "options": "--password " * 20_000,
}


@pytest.mark.parametrize("name", sorted(PATHOLOGICAL))
def test_pathological_inputs_stay_fast(name):
    text = PATHOLOGICAL[name]
    started = time.perf_counter()
    tokenize(text, PrivacyVault("s1"))
    register_credentials(text, PrivacyVault("s2"))
    assert time.perf_counter() - started < 5.0


# --- Fix round 1 : IPv6 collée à une étiquette, queues de chevauchement, userinfo d'URL ---------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("v=spf1 ip6:2001:db8::/32 ~all", "v=spf1 ip6:IP_PRIVATE_001/32 ~all"),
        ("ip6:2001:db8::1", "ip6:IP_PRIVATE_001"),
        ("inet6:fe80::1", "inet6:IP_PRIVATE_001"),
        ("ipv6:fe80::1", "ipv6:IP_PRIVATE_001"),
        ("source:2001:db8::5", "source:IP_PRIVATE_001"),
        ("scope:fe80::1", "scope:IP_PRIVATE_001"),
        ("eth0:fe80::1", "eth0:IP_PRIVATE_001"),
        ("addr:fe80::1%eth0", "addr:IP_PRIVATE_001"),
        ("peer ip6:2001:db8:0:0:0:0:0:1, ok", "peer ip6:IP_PRIVATE_001, ok"),
    ],
)
def test_ipv6_glued_to_a_hex_ending_label_is_detected(text, expected):
    v = PrivacyVault("s1")
    assert tokenize(text, v) == expected


@pytest.mark.parametrize(
    "text",
    [
        "std::vector<int> Foo::bar Foo::bad Cache::DB std::decode x::dead",
        "ns::a::b::c std::collections::HashMap a::b::c foo::bad::beef",
    ],
)
def test_ipv6_scope_operators_are_still_rejected_after_prefix_retry(text):
    v = PrivacyVault("s1")
    assert tokenize(text, v) == text


def test_ipv6_all_hex_label_is_hidden_whole_never_leaked():
    # ``dc:fe80::1`` est aussi une adresse valide (comme ``64:ff9b::1`` ou ``dead:beef::1``) :
    # impossible de couper sans risquer de laisser fuir un bout d'adresse réelle ; on cache tout.
    v = PrivacyVault("s1")
    out = tokenize("dc:fe80::1", v)
    assert "fe80" not in out and "dc" not in out
    assert v.rehydrate(find_placeholders(out)[0]) == "dc:fe80::1"


@pytest.mark.parametrize(
    ("text", "expected", "values"),
    [
        ("10.0.0.5.corp.local", "IP_PRIVATE_001.DOMAIN_001", ["10.0.0.5", "corp.local"]),
        (
            "192.168.1.10.internal.corp",
            "IP_PRIVATE_001.DOMAIN_001",
            ["192.168.1.10", "internal.corp"],
        ),
        ("10.0.0.5.nip.io", "IP_PRIVATE_001.DOMAIN_001", ["10.0.0.5", "nip.io"]),
        ("corp.local/etc/passwd", "DOMAIN_001PATH_001", ["corp.local", "/etc/passwd"]),
        ("10.0.0.5/etc/passwd", "IP_PRIVATE_001PATH_001", ["10.0.0.5", "/etc/passwd"]),
        (
            "10.0.0.5.corp.local/etc/passwd",
            "IP_PRIVATE_001.DOMAIN_001PATH_001",
            ["10.0.0.5", "corp.local", "/etc/passwd"],
        ),
    ],
)
def test_tail_left_by_an_overlap_is_rescanned_and_tokenized(text, expected, values):
    v = PrivacyVault("s1")
    out = tokenize(text, v)
    assert out == expected
    assert [v.rehydrate(p) for p in find_placeholders(out)] == values
    assert tokenize(out, v) == out
    assert detect(out) == []


def test_path_tail_after_a_host_absorbs_a_domain_looking_last_segment():
    v = PrivacyVault("s1")
    assert tokenize("corp.local/tools/linpeas.sh", v) == "DOMAIN_001PATH_001"
    assert v.rehydrate("PATH_001") == "/tools/linpeas.sh"
    assert tokenize("scp github.com/org/private-repo.git", v) == "scp DOMAIN_002PATH_002"
    assert v.rehydrate("PATH_002") == "/org/private-repo.git"


def test_overlap_tail_rescan_keeps_detections_consistent_with_detect():
    text = "ping 10.0.0.5.corp.local now"
    found = detect(text)
    assert [(d.category, d.value) for d in found] == [
        (Category.IP_PRIVATE, "10.0.0.5"),
        (Category.DOMAIN, "corp.local"),
    ]
    assert all(text[d.start : d.end] == d.value for d in found)


def test_tokenize_url_userinfo_password_is_secret_gated_user_is_user():
    v = PrivacyVault("s1")
    out = tokenize("http://admin:P@ss123@10.0.0.5/x", v)
    assert out == "http://USER_001:CRED_001@URL_001"
    assert "P@ss123" not in out and "admin" not in out
    assert v.category_of("CRED_001") is Category.CRED
    assert v.category_of("USER_001") is Category.USER
    assert v.rehydrate("CRED_001") is None
    assert v.rehydrate("CRED_001", allow_secret=True) == "P@ss123"
    # aucun placeholder rehydratable sans ``allow_secret`` ne contient le mot de passe
    for placeholder in find_placeholders(out):
        assert "P@ss123" not in (v.rehydrate(placeholder) or "")


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("http://admin:P@ss123@10.0.0.5/x", "P@ss123"),
        ("git clone https://bob:tok3n@github.com/org/private-repo.git", "tok3n"),
        ("curl 'ftp://u:s3cr3t@dc01.corp.local:2121/a/b?x=1'", "s3cr3t"),
        # identité dans une URL imbriquée dans la requête d'une autre URL
        ("http://h.corp.local/?next=https://u:Sup3r@evil.test/x", "Sup3r"),
        ("a http://x:p1@h1.local b https://y:p2@h2.local c", "p1"),
    ],
)
def test_tokenize_never_leaves_url_userinfo_password_in_a_rehydratable_token(text, secret):
    v = PrivacyVault("s1")
    out = tokenize(text, v)
    assert secret not in out
    for placeholder in find_placeholders(out):
        assert secret not in (v.rehydrate(placeholder) or "")
        if secret in (v.rehydrate(placeholder, allow_secret=True) or ""):
            assert v.category_of(placeholder) is Category.CRED


def test_tokenize_url_userinfo_is_order_independent_with_register_credentials():
    text = "curl http://admin:P@ss123@10.0.0.5/x"
    direct = tokenize(text, PrivacyVault("s1"))
    v = PrivacyVault("s2")
    composed = tokenize(register_credentials(text, v), v)
    assert direct == composed == "curl http://USER_001:CRED_001@URL_001"
    v = PrivacyVault("s3")
    assert register_credentials(tokenize(text, v), v) == direct


def test_url_without_password_stays_one_url_token_and_detect_reports_userinfo():
    v = PrivacyVault("s1")
    assert tokenize("ssh://root@10.0.0.5", v) == "URL_001"
    found = detect("http://admin:P@ss123@10.0.0.5/x")
    assert [(d.category, d.value) for d in found] == [
        (Category.USER, "admin"),
        (Category.CRED, "P@ss123"),
        (Category.URL, "10.0.0.5/x"),
    ]


# --- Fix round 2 : queue de chemin bornée, reste d'URL à identité, chemin après host:port -------

HOST_TAIL_SHAPES = {
    "ip path ip path": "10.0.0.5/a/b/10.0.0.6/c/d/" * 7_000,
    "srv www ip": "".join(f"/srv/www/10.0.{i % 250}.{i % 200}/x" for i in range(9_000)),
    "domain path": "corp.local/a/b/" * 12_000,
    "host port path": "10.0.0.5:8080/a/b/" * 10_000,
}


@pytest.mark.parametrize("name", sorted(HOST_TAIL_SHAPES))
def test_host_path_tails_stay_linear(name):
    text = HOST_TAIL_SHAPES[name]
    started = time.perf_counter()
    tokenize(text, PrivacyVault("s1"))
    assert time.perf_counter() - started < 2.0


def test_repeated_host_path_shapes_are_still_fully_tokenized():
    v = PrivacyVault("s1")
    out = tokenize("10.0.0.5/a/b/10.0.0.6/c/d/" * 3, v)
    assert detect(out) == [] and "/a/b" not in out and "10.0.0" not in out
    out = tokenize("ls /srv/www/10.0.0.1/x/srv/www/10.0.0.2/x", v)
    assert out == "ls PATH_002" and "10.0.0" not in out


@pytest.mark.parametrize(
    ("url", "hidden", "remainder"),
    [
        ("postgres://app:s3cr3t@db:5432/prod", ["db", "prod", "5432"], "db:5432/prod"),
        ("http://u:pw@localhost:8080/x", ["localhost", "8080"], "localhost:8080/x"),
        (
            "https://u:pw@corp.local/a/b?key=SECRETKEY",
            ["corp", "SECRETKEY", "key="],
            "corp.local/a/b?key=SECRETKEY",
        ),
        ("ftp://u:pw@10.0.0.5:2121/#frag", ["10.0.0.5", "frag"], "10.0.0.5:2121/#frag"),
    ],
)
def test_credentialed_url_remainder_is_one_url_token(url, hidden, remainder):
    v = PrivacyVault("s1")
    out = tokenize(f"run {url} now", v)
    scheme = url.split("://")[0]
    assert out == f"run {scheme}://USER_001:CRED_001@URL_001 now"
    for fragment in hidden + ["pw", "s3cr3t"]:
        assert fragment not in out.replace("CRED_001", "")
    assert v.category_of("URL_001") is Category.URL
    assert v.rehydrate("URL_001") == remainder
    assert v.rehydrate("CRED_001") is None
    assert v.rehydrate("CRED_001", allow_secret=True) in ("s3cr3t", "pw")


def test_credentialed_url_nested_in_a_query_hides_everything_around_it():
    v = PrivacyVault("s1")
    out = tokenize("http://h.corp.local/?next=https://u:Sup3r@evil.test/x?k=V", v)
    assert out == "http://URL_001USER_001:CRED_001@URL_002"
    for fragment in ("corp", "evil", "Sup3r", "next", "k=V"):
        assert fragment not in out
    for placeholder in find_placeholders(out):
        assert "Sup3r" not in (v.rehydrate(placeholder) or "")


def test_credentialed_url_after_register_credentials_gets_the_same_shape():
    # ``register_credentials`` d'abord : les placeholders d'identité sont déjà dans le texte.
    v = PrivacyVault("s1")
    registered = register_credentials("psql postgres://app:s3cr3t@db:5432/prod?x=1", v)
    assert registered == "psql postgres://USER_001:CRED_001@db:5432/prod?x=1"
    assert tokenize(registered, v) == "psql postgres://USER_001:CRED_001@URL_001"
    assert v.rehydrate("URL_001") == "db:5432/prod?x=1"
    # idempotent, et une identité déjà tokenisée n'est jamais ré-enregistrée
    again = "psql postgres://USER_001:CRED_001@URL_001"
    assert tokenize(again, v) == again


def test_credentialed_url_with_real_user_and_placeholder_password():
    v = PrivacyVault("s1")
    v.register("s3cr3t", Category.CRED)
    out = tokenize("x://admin:CRED_001@db:5432/prod", v)
    assert out == "x://USER_001:CRED_001@URL_001"


@pytest.mark.parametrize(
    ("text", "expected", "values"),
    [
        (
            "10.0.0.5:8080/etc/passwd",
            "IP_PRIVATE_001:8080PATH_001",
            ["10.0.0.5", "/etc/passwd"],
        ),
        (
            "corp.local:8080/etc/passwd",
            "DOMAIN_001:8080PATH_001",
            ["corp.local", "/etc/passwd"],
        ),
        (
            "curl corp.local:443/srv/www/x.php now",
            "curl DOMAIN_001:443PATH_001 now",
            ["corp.local", "/srv/www/x.php"],
        ),
    ],
)
def test_path_tail_after_host_and_port_is_tokenized(text, expected, values):
    v = PrivacyVault("s1")
    out = tokenize(text, v)
    assert out == expected
    assert [v.rehydrate(p) for p in find_placeholders(out)] == values
    assert tokenize(out, v) == out


def test_host_and_port_without_a_real_path_are_left_alone():
    v = PrivacyVault("s1")
    assert tokenize("10.0.0.5:8080/admin and 10.0.0.5:80", v) == (
        "IP_PRIVATE_001:8080/admin and IP_PRIVATE_001:80"
    )


def test_credentialed_url_with_empty_host_never_keeps_the_password_in_a_url_token():
    v = PrivacyVault("s1")
    out = tokenize("open http://u:PW9x@/etc/shadow/z now", v)
    assert out == "open http://USER_001:CRED_001@URL_001 now"
    assert v.rehydrate("URL_001") == "/etc/shadow/z"
    assert v.rehydrate("CRED_001") is None


# --- Fix round 3 : reste d'URL après register_credentials, identité à utilisateur vide ---------


@pytest.mark.parametrize(
    ("text", "registered", "expected", "hidden"),
    [
        (
            "psql postgres://app:s3cr3t@db:5432/app",
            "psql postgres://USER_001:CRED_001@db:5432/USER_001",
            "psql postgres://USER_001:CRED_001@URL_001USER_001",
            ["db", "5432", "s3cr3t", "app"],
        ),
        (
            "postgres://app:db@db:5432/prod",
            "postgres://USER_001:CRED_001@CRED_001:5432/prod",
            "postgres://USER_001:CRED_001@CRED_001URL_001",
            ["db", "5432", "prod", "app"],
        ),
        (
            "mongodb://u:p@h1:27017,h2:27017/db?replicaSet=rs0",
            "mongodb://USER_001:CRED_001@h1:27017,USER_002:CRED_002",
            "mongodb://USER_001:CRED_001@URL_001USER_002:CRED_002",
            ["h1", "h2", "27017", "replicaSet", "rs0"],
        ),
    ],
)
def test_register_first_then_tokenize_hides_the_remainder_around_placeholders(
    text, registered, expected, hidden
):
    v = PrivacyVault("s1")
    assert register_credentials(text, v) == registered
    out = tokenize(registered, v)
    assert out == expected
    for fragment in hidden:
        assert fragment not in out
    # aucun jeton réhydratable sans ``allow_secret`` ne contient un mot de passe
    for placeholder in find_placeholders(out):
        value = v.rehydrate(placeholder) or ""
        assert "s3cr3t" not in value and value != "p"
    assert tokenize(out, v) == out  # idempotent


def test_register_first_remainder_pieces_are_the_text_between_placeholders():
    v = PrivacyVault("s1")
    register_credentials("psql postgres://app:s3cr3t@db:5432/app", v)
    tokenize("psql postgres://USER_001:CRED_001@db:5432/USER_001", v)
    assert v.rehydrate("URL_001") == "db:5432/"
    w = PrivacyVault("s2")
    register_credentials("postgres://app:db@db:5432/prod", w)
    tokenize("postgres://USER_001:CRED_001@CRED_001:5432/prod", w)
    assert w.rehydrate("URL_001") == ":5432/prod"


def test_register_first_remainder_that_is_only_separators_between_placeholders_is_kept():
    v = PrivacyVault("s1")
    text = "x://USER_001:CRED_001@HOST_INTERNAL_001:CRED_002/CRED_003"
    assert tokenize(text, v) == text
    assert v.known_fingerprints() == set()


def test_register_first_nested_identity_inside_the_remainder_is_split_too():
    v = PrivacyVault("s1")
    registered = register_credentials("x://app:s3cr3t@h/?next=https://u:Sup3r@evil.test/x", v)
    assert registered == "x://USER_001:CRED_001@h/?next=https://USER_002:CRED_002@evil.test/x"
    out = tokenize(registered, v)
    assert out == "x://USER_001:CRED_001@URL_001USER_002:CRED_002URL_002"
    for fragment in ("evil", "Sup3r", "next", "h/"):
        assert fragment not in out
    assert v.rehydrate("CRED_002") is None
    assert v.rehydrate("URL_002") == "@evil.test/x"


def test_empty_user_url_password_is_secret_gated():
    v = PrivacyVault("s1")
    out = tokenize("redis://:justpw@cache:6379/0", v)
    assert out == "redis://:CRED_001@URL_001"
    assert "justpw" not in out and "cache" not in out and "6379" not in out
    assert v.category_of("CRED_001") is Category.CRED
    assert v.category_of("USER_001") is None  # pas de jeton USER pour un utilisateur vide
    assert v.rehydrate("CRED_001") is None
    assert v.rehydrate("CRED_001", allow_secret=True) == "justpw"
    assert v.rehydrate("URL_001") == "cache:6379/0"
    for placeholder in find_placeholders(out):
        assert "justpw" not in (v.rehydrate(placeholder) or "")


def test_empty_user_url_with_register_credentials_gets_the_same_shape():
    v = PrivacyVault("s1")
    registered = register_credentials("redis-cli -u redis://:justpw@cache:6379/0", v)
    assert registered == "redis-cli -u redis://:CRED_001@cache:6379/0"
    assert tokenize(registered, v) == "redis-cli -u redis://:CRED_001@URL_001"
    assert v.rehydrate("CRED_001") is None


def test_empty_user_url_detect_reports_cred_and_remainder_only():
    found = detect("redis://:justpw@cache:6379/0")
    assert [(d.category, d.value) for d in found] == [
        (Category.CRED, "justpw"),
        (Category.URL, "cache:6379/0"),
    ]
