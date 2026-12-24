#!/usr/bin/env bash
# Disposable GitHub runner only. No QEMU NIC, host disks, port forwarding,
# guest sharing or TCG fallback. Production helpers run only inside the VM.
set -euo pipefail
[[ $GITHUB_REF == refs/heads/codex/kvm-virtual-sim && $RUNNER_ENVIRONMENT == github-hosted ]]
test -c /dev/kvm && test -w /dev/kvm && test -r /dev/kvm
[[ $(id -u) != 0 && $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
root=$(mktemp -d "$RUNNER_TEMP/linux-net.XXXXXX")
cp -R tools/radio-kvm/linux "$root/prep"
mkdir -p "$root/source"
git archive "$GITHUB_SHA" bin test/sim |tar -xf - -C "$root/source"
sudo apt-get -qq update
sudo apt-get -y --no-install-recommends install qemu-system-x86 seabios
qemu-system-x86_64 --version
qemu-system-x86_64 -accel help |grep -w kvm
version=$(sed -n 's/^version=//p' module.prop)
code=$(sed -n 's/^versionCode=//p' module.prop)
[[ "$version" == v6.3.0-rc.2 && "$code" == 6029302 ]]
(cd daemon/hnc_httpd
 CGO_ENABLED=0 go test -mod=readonly -c -tags hnc_kernel_vm -ldflags="-X main.version=$version -X main.versionCode=$code" -o "$root/tc.test" .
 CGO_ENABLED=0 go test -mod=readonly -c -tags hnc_kernel_vm -o "$root/modem.test" ./internal/qmibands)
cd "$root"
sha256sum tc.test modem.test
# Use the same Debian 13 guest packages and binary checksums as the TCG lab.
# No /dev/kvm, repository, credentials, or CI runner environment inside this
# image build. QEMU runs separately as the ordinary runner user.
docker build -t hnc-guest-prep - <<'DOCKER'
FROM debian:13-slim
RUN apt-get update && apt-get -y install --no-install-recommends ca-certificates curl python3 libcap2 libelf1t64 libidn2-0 libzstd1 util-linux mawk
DOCKER
build=(docker run --rm --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt=no-new-privileges -v "$root:/job" -w /job/prep)
"${build[@]}" hnc-guest-prep python3 -IB setup.py --download
vmlinuz=prep/tools/kernel/boot/vmlinuz-6.12.117+deb13-amd64
test -r "$vmlinuz"
sha256sum "$vmlinuz"
failed=0
for mode in modem offline full clients distribution ipv6 sustained modes voice; do
  bin=tc.test
  [[ $mode != modem ]] || bin=modem.test
  "${build[@]}" --network=none -e J=/job/source -e LAB="/job/$bin" hnc-guest-prep python3 -IB image.py "$GITHUB_SHA" "$mode" "$mode"
  dir=prep/results/$mode
  sha256sum "$dir/guest.cpio"
  log="guest-$mode.log"
  echo "START $mode $(date -u -Iseconds)"
  rc=0
  timeout -k 5 720 qemu-system-x86_64 \
    -machine pc,accel=kvm -cpu host -smp 2 -m 1536 -no-user-config -nodefaults -no-reboot -nic none \
    -display none -monitor none -serial stdio -kernel "$vmlinuz" -initrd "$dir/guest.cpio" \
    -append 'console=ttyS0 quiet loglevel=3 panic=1 rdinit=/init hnc_tc_lab=1' < /dev/null > "$log" 2>&1 || rc=$?
  rm -f "$dir/guest.cpio"
  if [[ $mode == modem ]]; then marker='^--- PASS: TestQRTRKernelControlGuest '; else marker='^HTTP_TC_LAB_OK=1'; fi
  if [[ $rc == 0 ]] && grep -aFq "HNC_VM_START mode=$mode ref=$GITHUB_SHA kernel=6.12.117+deb13-amd64" "$log" &&
      grep -aq '^HNC_VM_ISOLATED=1' "$log" && grep -aq "^HNC_VM_EXIT mode=$mode rc=0" "$log" &&
      grep -aq '^--- PASS: Test' "$log" && grep -aq "$marker" "$log" && ! grep -aEq '^--- (FAIL|SKIP):' "$log"; then
    echo "KVM_PASS $mode $(date -u -Iseconds)"
  else
    failed=1
    echo "KVM_FAIL $mode $(date -u -Iseconds) qemu=$rc"
  fi
  # Only lab data, created entirely in a disposable, offline network.
  sed 's/^/GUEST /' "$log"
done
exit "$failed"
