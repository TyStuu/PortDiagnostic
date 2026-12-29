"""Banner parsing. The tests under TASK 7 fail until the parser is extended.

Spec:
  * version is the upstream version only ("6.6.1"); "p1" goes in patch.
  * distro_revision is the package revision that a backport check needs.
  * If the revision contains "ubuntu", the distro is ubuntu, whatever the label
    says. Metasploitable 2 is Ubuntu but its SSH banner says "Debian-8ubuntu1".
  * Leave a field as None when the banner doesn't say. Never guess.
  * Only trust text where that service would really put it.
"""

import pytest

from portdiagnostic.identify.banner import identify


def http(*headers: str) -> str:
    return "\r\n".join(["HTTP/1.1 200 OK", *headers])


# --- Already working -------------------------------------------------------


@pytest.mark.parametrize(
    ("banner", "product", "version"),
    [
        ("SSH-2.0-OpenSSH_9.6", "openssh", "9.6"),
        ("SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13", "openssh", "6.6.1"),
        (http("Server: Apache/2.4.7 (Ubuntu)"), "apache", "2.4.7"),
        (http("Date: today", "Server: nginx/1.24.0"), "nginx", "1.24.0"),
    ],
)
def test_product_and_version(banner, product, version):
    found = identify(banner)
    assert (found.product, found.version) == (product, version)


@pytest.mark.parametrize("banner", [None, "", "220 mail ready", http("Server: Apache")])
def test_unrecognised_is_none(banner):
    assert identify(banner) is None


def test_missing_details_stay_none():
    found = identify("SSH-2.0-OpenSSH_9.6")
    assert (found.patch, found.distro, found.distro_revision) == (None, None, None)


# --- TASK 7 ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("banner", "patch", "distro", "revision"),
    [
        ("SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13", "p1", "ubuntu", "2ubuntu2.13"),
        ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "p1", "debian", "2+deb12u3"),
        ("SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1", "p1", "ubuntu", "8ubuntu1"),
        ("SSH-2.0-OpenSSH_9.6p1", "p1", None, None),
    ],
)
def test_openssh_keeps_patch_and_distro(banner, patch, distro, revision):
    found = identify(banner)
    assert (found.patch, found.distro, found.distro_revision) == (patch, distro, revision)


def test_apache_keeps_distro_but_does_not_invent_a_revision():
    found = identify(http("Server: Apache/2.2.8 (Ubuntu) DAV/2"))
    assert found.distro == "ubuntu"
    assert found.distro_revision is None


def test_vsftpd():
    found = identify("220 (vsFTPd 2.3.4)")
    assert (found.product, found.version) == ("vsftpd", "2.3.4")


def test_product_name_in_the_wrong_place_is_ignored():
    banner = http("X-Note: OpenSSH_9.9", "Server: nginx/1.24.0")
    assert identify(banner).product == "nginx"


def test_ssh_line_in_an_http_response_is_ignored():
    banner = http("Server: nginx/1.24.0", "", "SSH-2.0-OpenSSH_9.9")
    assert identify(banner).product == "nginx"


def test_nginx_keeps_distro():
    found = identify(http("Server: nginx/1.18.0 (Ubuntu)"))
    assert (found.distro, found.distro_revision) == ("ubuntu", None)
