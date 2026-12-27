// Boot the virtual machine once in Node, install Alpine's packages, and save the files that the web page adds.
// Usage: node image.mjs STAGE OUT   (run by build.py, in a folder where the npm package "unkernel" is installed)
import { createKernel, directBackend, fetchDistro, nodeFs } from "unkernel";
import { copyFileSync } from "node:fs";

const [stage, out] = process.argv.slice(2);
const PACKAGES = "openssl openssh-client-default openssh-keygen openssh-server nginx tzdata";
const image = await fetchDistro("alpine");
const vm = await createKernel({
  distro: image, net: directBackend(), log: () => {},
  mounts: { "/mnt/stage": nodeFs(stage), "/mnt/out": nodeFs(out) },
});
const { stdout, stderr, exitCode } = await vm.exec("sh", ["-euc", `
  apk info -v | sort > /tmp/before
  apk add -q ${PACKAGES}
  apk info -v | sort > /tmp/after
  : > /tmp/files
  # Installed or updated packages, as "name version license source"
  grep -vxFf /tmp/before /tmp/after | while read -r nv; do
    name=\${nv%-*-r*}
    apk info -qL "$name" | grep -vE '^(usr/share/(man|doc|licenses|vim)|etc/init.d|etc/conf.d|etc/logrotate.d|usr/lib/debug|var/www)' >> /tmp/files || true
    echo "$nv | $(apk info -q --license "$name" | sed "s/.*license: *//" | tr "\\n" " ")| https://gitlab.alpinelinux.org/alpine/aports/-/tree/3.24-stable/main" >> /tmp/list
  done
  cp /mnt/stage/bin/* /usr/local/bin/; chmod 755 /usr/local/bin/*
  mkdir -p /usr/share/pqsee-demo; cp -R /mnt/stage/share/* /usr/share/pqsee-demo/
  cp -R /mnt/stage/examples /root/; chmod -R u=rwX,go=rX /root/examples
  cd /
  { cat /tmp/files; echo etc/passwd; echo etc/group; echo etc/shadow; echo lib/apk/db/installed; echo etc/apk/world
    find usr/local/bin usr/share/pqsee-demo root/examples -type f; } | sort -u | while read -r f; do if [ -L "$f" ] || [ -f "$f" ]; then echo "$f"; fi; done > /tmp/tar
  tar -czf /tmp/guest.tgz -T /tmp/tar
  cp /tmp/guest.tgz /mnt/out/guest.bin; cp /tmp/list /mnt/out/packages.txt
`], { user: "root" });
process.stdout.write(stdout); process.stderr.write(stderr);
if (exitCode === 0) copyFileSync(image, `${out}/alpine.erofs`);
process.exit(exitCode ?? 1);
