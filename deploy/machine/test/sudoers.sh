#!/bin/sh
# Checks a Drydock sudoers file with the real sudo, inside a throwaway
# container: run by "make sudoers-test", with deploy/machine mounted on /src.
#   sudoers.sh FILE [strict]
# strict: the file must also refuse malformed arguments, not only the scripts.
set -u
command -v su >/dev/null && command -v sudo >/dev/null ||
    dnf -q -y install sudo util-linux >/dev/null 2>&1 || exit 1
useradd -m drydock
install -d -m 0755 /usr/libexec/drydock
for s in audit remediate snapshot; do install -m 0755 "/src/$s" "/usr/libexec/drydock/$s"; done
install -m 0440 "/src/$1" /etc/sudoers.d/drydock
# The global settings ANSSI recommends must not break the Drydock account.
printf 'Defaults noexec, requiretty, use_pty, umask=0027, ignore_dot, env_reset, passwd_timeout=1\n' >/etc/sudoers.d/00-anssi
chmod 0440 /etc/sudoers.d/00-anssi
visudo -c >/dev/null || { echo "visudo refuses $1"; exit 1; }

failed=0
expect() {
    if su -s /bin/sh drydock -c "sudo -n -l $2" >/dev/null 2>&1; then got=allow; else got=deny; fi
    [ "$got" = "$1" ] || { echo "$1 expected, got $got: $2"; failed=1; }
}
sha=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
expect allow "/usr/libexec/drydock/audit version"
expect allow "/usr/libexec/drydock/audit software"
expect allow "/usr/libexec/drydock/audit evaluate xccdf_org.ssgproject.content_profile_anssi_bp28_high"
expect allow "/usr/libexec/drydock/remediate version"
expect allow "/usr/libexec/drydock/remediate check $sha"
expect allow "/usr/libexec/drydock/remediate apply $sha"
expect allow "/usr/libexec/drydock/snapshot check vm-01"
expect allow "/usr/libexec/drydock/snapshot create vm-01 drydock-20261209"
expect deny "/usr/libexec/drydock/audit"
expect deny "/usr/libexec/drydock/audit version extra"
expect deny "/usr/libexec/drydock/remediate install $sha"
expect deny "/usr/libexec/drydock/snapshot delete vm-01"
expect deny "/bin/sh"
if [ "${2:-}" = strict ]; then
    expect deny "/usr/libexec/drydock/audit evaluate a b"
    expect deny "/usr/libexec/drydock/remediate check not-a-digest"
    expect deny "/usr/libexec/drydock/snapshot create vm-01 other"
fi

# A real run must reach the script, which execs other programs despite noexec.
out=$(su -s /bin/sh drydock -c "sudo -n /usr/libexec/drydock/audit version" 2>&1 </dev/null)
case "$out" in
"drydock-audit 1"*) ;;
*) echo "the audit script did not run: $out"; failed=1 ;;
esac

[ "$failed" -eq 0 ] && echo "$1: $(sudo -V | head -n 1), ok"
exit "$failed"
