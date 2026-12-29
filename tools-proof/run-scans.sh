#!/bin/bash
cd ~/workspace/shaded-jar-proof
export TMPDIR=$PWD/tools-proof/tmp GRYPE_DB_CACHE_DIR=$PWD/tools-proof/grype-db JAVA_HOME=$PWD/tools-proof/jre
mkdir -p tools-proof/fat-dir && cp production/app/target/fatapp-1.0.jar tools-proof/fat-dir/
echo "=== GRYPE DB UPDATE $(date) ==="; ./tools-proof/bin/grype db update 2>&1 | tail -3
echo "=== GRYPE ORIGINAL ==="; ./tools-proof/bin/grype dir:tools-proof/original-libs -o json --file tools-proof/grype-original.json 2>tools-proof/grype-original.log; echo exit:$?
echo "=== GRYPE FAT ==="; ./tools-proof/bin/grype dir:tools-proof/fat-dir -o json --file tools-proof/grype-fat.json 2>tools-proof/grype-fat.log; echo exit:$?
echo "=== TRIVY ORIGINAL ==="; ./tools-proof/bin/trivy rootfs --quiet --timeout 15m --cache-dir $PWD/tools-proof/trivy-cache --format cyclonedx --output tools-proof/trivy-original.cdx.json tools-proof/original-libs; echo exit:$?
echo "=== TRIVY FAT ==="; ./tools-proof/bin/trivy rootfs --quiet --timeout 15m --cache-dir $PWD/tools-proof/trivy-cache --format cyclonedx --output tools-proof/trivy-fat.cdx.json tools-proof/fat-dir; echo exit:$?
echo "=== OWASP ORIGINAL ==="; timeout 900 ./tools-proof/dependency-check/bin/dependency-check.sh --data $PWD/tools-proof/dc-data --scan tools-proof/original-libs --format JSON --out tools-proof/owasp-original --project original-libs --disableAssembly 2>&1 | tail -15; echo exit:$?
echo "=== OWASP FAT ==="; timeout 600 ./tools-proof/dependency-check/bin/dependency-check.sh --noupdate --data $PWD/tools-proof/dc-data --scan tools-proof/fat-dir --format JSON --out tools-proof/owasp-fat --project fat-jar --disableAssembly 2>&1 | tail -15; echo exit:$?
echo "=== ALL DONE $(date) ==="
