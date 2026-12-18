#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
#
# Build policy v2 MigTD images that authenticate each other, for migration and
# rebinding tests on TDX hosts.
#
# The template policy artifacts in config/templates cannot authenticate a peer:
# the template TCB mapping only lists a placeholder SERVTD_INFO_HASH, and its
# signing key is not published. This script:
#   1. creates (or reuses) a throwaway signer PKI and an empty numbered servTD CRL,
#   2. packages config/templates/policy_v2.json with platform collateral,
#      once with policySvn 1 and once with policySvn 2,
#   3. builds the images, computes each SERVTD_INFO_HASH with migtd-hash, signs a
#      TCB mapping that lists every hash, and enrolls it (the mapping is not
#      measured, so the hashes do not change),
#   4. checks the result with migtd-policy-verifier.
#
# Variants:
#   ra       remote attestation enabled: migtd_old (isvsvn 1), migtd_new (isvsvn 2)
#   skip-ra  test_disable_ra_and_accept_all, debug build: migtd (isvsvn 1).
#            This build does not measure the policy, so it has one measurement.
#
# TEST ONLY: the generated private keys are written to <output>/pki.

set -euo pipefail

PROJECT_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT="$PROJECT_ROOT/target/policy_v2_test"
COLLATERAL="$PROJECT_ROOT/config/collateral_pre_production_fmspc.json"
FETCH_COLLATERAL=""
MANIFEST="$PROJECT_ROOT/config/servtd_info.json"
VARIANTS="ra,skip-ra"
IMAGE_ARGS=()

usage() {
    cat <<EOM
Usage: $(basename "$0") [OPTION]... [-- CARGO_IMAGE_ARG...]
  -o, --output DIR              Output directory (default: target/policy_v2_test).
                                An existing DIR/pki is reused.
  -c, --collateral FILE         Platform collateral to package
                                (default: config/collateral_pre_production_fmspc.json)
      --fetch-collateral ENV    Fetch fresh collateral from Intel PCS instead;
                                ENV is pre-production or production
  -m, --manifest FILE           TD info manifest (ATTRIBUTES, XFAM, MRCONFIGID,
                                MROWNER, MROWNERCONFIG) used for the hashes
                                (default: config/servtd_info.json)
      --variants LIST           Comma-separated variants: ra, skip-ra (default: ra,skip-ra)
  -h, --help                    Show this help

Arguments after -- are passed to every 'cargo image' call, for example:
  -- --no-tdinfo
  -- --no-tdinfo --log-level info
  -- --no-default-features --features stack-guard,virtio-serial

To reproduce a previous output, reuse its directory and collateral:
  $(basename "$0") -o DIR -c DIR/policy/collateral.json
EOM
}

die() {
    echo "Error: $*" >&2
    exit 1
}

log() {
    printf '\n=== %s\n' "$*"
}

while [[ $# -gt 0 ]]; do
    case $1 in
        -o|--output) OUT=$2; shift 2 ;;
        -c|--collateral) COLLATERAL=$2; shift 2 ;;
        --fetch-collateral) FETCH_COLLATERAL=$2; shift 2 ;;
        -m|--manifest) MANIFEST=$2; shift 2 ;;
        --variants) VARIANTS=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        --) shift; IMAGE_ARGS=("$@"); break ;;
        *) usage >&2; die "unknown option $1" ;;
    esac
done

case $FETCH_COLLATERAL in
    ""|pre-production|production) ;;
    *) die "--fetch-collateral must be pre-production or production" ;;
esac
BUILD_RA=false
BUILD_SKIP_RA=false
for variant in ${VARIANTS//,/ }; do
    case $variant in
        ra) BUILD_RA=true ;;
        skip-ra) BUILD_SKIP_RA=true ;;
        *) die "unknown variant $variant" ;;
    esac
done

# Merge --features and --debug with the ones the variants add; the policy
# options and the output path are owned by this script.
EXTRA_FEATURES=""
DEBUG=false
EXT=bin
PASS_ARGS=()
for ((i = 0; i < ${#IMAGE_ARGS[@]}; i++)); do
    arg=${IMAGE_ARGS[i]}
    case $arg in
        --features) i=$((i + 1)); EXTRA_FEATURES+=",${IMAGE_ARGS[i]}" ;;
        --features=*) EXTRA_FEATURES+=",${arg#*=}" ;;
        --debug) DEBUG=true ;;
        --image-format) i=$((i + 1)); PASS_ARGS+=("$arg" "${IMAGE_ARGS[i]}")
            [[ ${IMAGE_ARGS[i]} == igvm ]] && EXT=igvm ;;
        --image-format=*) PASS_ARGS+=("$arg"); [[ ${arg#*=} == igvm ]] && EXT=igvm ;;
        -o|--output|--output=*|--policy|--policy=*|--policy-v2|--policy-issuer-chain*|\
        --signer-anchor*|--servtd-tcb-mapping*|--servtd-corim*|--root-ca*)
            die "$arg is set by this script" ;;
        *) PASS_ARGS+=("$arg") ;;
    esac
done

[[ -f $MANIFEST ]] || die "manifest $MANIFEST not found"
MANIFEST=$(readlink -f "$MANIFEST")
if [[ -z $FETCH_COLLATERAL ]]; then
    [[ -f $COLLATERAL ]] || die "collateral $COLLATERAL not found"
    COLLATERAL=$(readlink -f "$COLLATERAL")
fi
for cmd in jq openssl cargo; do
    command -v "$cmd" >/dev/null || die "$cmd not found in PATH"
done

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
PKI="$OUT/pki"
POL="$OUT/policy"
IMG="$OUT/images"
BOOTSTRAP="$OUT/.bootstrap"
TOOLS="${CARGO_TARGET_DIR:-$PROJECT_ROOT/target}/debug"
rm -rf "$IMG" "$BOOTSTRAP"
mkdir -p "$POL" "$IMG" "$BOOTSTRAP"
cd "$PROJECT_ROOT"

log "Building host tools"
# One package per invocation: building the tools together unifies policy features.
for tool in json-signer servtd-collateral-generator migtd-policy-generator \
    migtd-collateral-generator migtd-hash migtd-policy-verifier; do
    cargo build -p "$tool"
done

if [[ ! -s "$PKI/migtd_issuer_chain.pem" ]]; then
    log "Generating TEST-ONLY signer PKI in $PKI"
    bash sh_script/key_gen.sh "$PKI"
fi
if [[ ! -s "$PKI/servtd.crl.pem" ]]; then
    bash sh_script/test/generate_empty_servtd_crl.sh \
        "$PKI/intermediate_ca.crt" "$PKI/intermediate_ca.key" "$PKI/servtd.crl.pem"
fi
cp "$PKI/migtd_issuer_chain.pem" "$POL/policy_issuer_chain.pem"
cp "$PKI/servtd.crl.pem" "$POL/servtd.crl.pem"

if [[ -n $FETCH_COLLATERAL ]]; then
    log "Fetching $FETCH_COLLATERAL collateral from Intel PCS"
    fetch_args=(-o "$POL/collateral.json")
    [[ $FETCH_COLLATERAL == pre-production ]] && fetch_args+=(--pre-production)
    "$TOOLS/migtd-collateral-generator" "${fetch_args[@]}"
elif [[ ! $COLLATERAL -ef "$POL/collateral.json" ]]; then
    cp "$COLLATERAL" "$POL/collateral.json"
fi

log "Packaging policy v2"
"$TOOLS/servtd-collateral-generator" --servtd-crl "$POL/servtd.crl.pem" \
    -o "$BOOTSTRAP/servtd_collateral.json"
for svn in 1 2; do
    # Allow every FMSPC in the packaged collateral; the template list goes stale.
    jq --argjson svn "$svn" --slurpfile c "$POL/collateral.json" '
        del(.collaterals, .servtdCollateral)
        | .policySvn = $svn
        | .policy |= map(if .global.platform.fmspc
            then .global.platform.fmspc.reference = [$c[0].platforms[].fmspc]
            else . end)' \
        config/templates/policy_v2.json > "$BOOTSTRAP/policy_data_svn$svn.json"
    "$TOOLS/migtd-policy-generator" v2 \
        --policy-data "$BOOTSTRAP/policy_data_svn$svn.json" \
        --collaterals "$POL/collateral.json" \
        --servtd-collateral "$BOOTSTRAP/servtd_collateral.json" \
        -o "$BOOTSTRAP/policy_v2_svn$svn.json"
    jq -c '{policyData: .}' "$BOOTSTRAP/policy_v2_svn$svn.json" > "$POL/policy_v2_svn$svn.json"
done

# "variant image svn", in non-decreasing SVN order as migtd-hash requires.
TARGETS=()
if $BUILD_RA; then TARGETS+=("ra migtd_old 1"); fi
if $BUILD_SKIP_RA; then TARGETS+=("skip-ra migtd 1"); fi
if $BUILD_RA; then TARGETS+=("ra migtd_new 2"); fi

build_images() { # $1 = signed mapping, $2 = output directory
    local target variant image svn features args
    for target in "${TARGETS[@]}"; do
        read -r variant image svn <<<"$target"
        mkdir -p "$2/$variant"
        args=(--policy-v2
            --policy "$POL/policy_v2_svn$svn.json"
            --policy-issuer-chain "$POL/policy_issuer_chain.pem"
            --servtd-tcb-mapping "$1"
            -o "$2/$variant/$image.$EXT")
        features=$EXTRA_FEATURES
        if [[ $variant == skip-ra ]]; then
            features+=",test_disable_ra_and_accept_all"
            args+=(--debug)
        elif $DEBUG; then
            args+=(--debug)
        fi
        if [[ -n $features ]]; then args+=(--features "${features#,}"); fi
        log "cargo image: $variant/$image.$EXT (policySvn $svn)"
        cargo image "${args[@]}" "${PASS_ARGS[@]}"
    done
}

servtd_hash() { # $1 = variant, $2 = image, extra migtd-hash args...
    local variant=$1 image=$2
    shift 2
    local args=(--manifest "$MANIFEST" --policy-v2 --image "$image")
    if [[ $variant == skip-ra ]]; then args+=(--test-disable-ra-and-accept-all); fi
    "$TOOLS/migtd-hash" "${args[@]}" "$@"
}

sign_mapping() { # $1 = mapping JSON, $2 = signed output
    # json-signer signs canonical serde_json bytes only: compact, sorted, no newline.
    jq -cjS . "$1" >"$1.canonical"
    "$TOOLS/json-signer" --sign --name tdTcbMapping \
        --private-key "$PKI/issuer_pkcs8.key" --input "$1.canonical" --output "$2"
    rm -f "$1.canonical"
}

new_mapping() {
    jq --arg issued "$(date -u +%Y-%m-%dT00:00:00Z)" \
        --arg next "$(date -u -d '+1 year' +%Y-%m-%dT00:00:00Z)" \
        '.issueDate = $issued | .nextUpdate = $next | .svnMappings = []' \
        config/templates/tcb_mapping.json
}

log "Bootstrap build with a placeholder mapping"
new_mapping | jq '.svnMappings = [{isvsvn: 1, tdMeasurements: {servtdInfoHash: ("0" * 96)}}]' \
    >"$BOOTSTRAP/tcb_mapping.json"
sign_mapping "$BOOTSTRAP/tcb_mapping.json" "$BOOTSTRAP/tcb_mapping_signed.json"
build_images "$BOOTSTRAP/tcb_mapping_signed.json" "$BOOTSTRAP"
# cargo image regenerates td-layout, which migtd-hash uses to find the CFV.
cargo build -p migtd-hash

log "Signing the TCB mapping"
new_mapping >"$POL/tcb_mapping.json"
for target in "${TARGETS[@]}"; do
    read -r variant image svn <<<"$target"
    servtd_hash "$variant" "$BOOTSTRAP/$variant/$image.$EXT" \
        --update-tcb-mapping "$POL/tcb_mapping.json" --mapping-isvsvn "$svn" >/dev/null
done
sign_mapping "$POL/tcb_mapping.json" "$POL/tcb_mapping_signed.json"

build_images "$POL/tcb_mapping_signed.json" "$IMG"

log "Checking the images against the signed mapping"
# The MigTD build and migtd-hash both take SERVTD_ATTR from this file.
SERVTD_ATTR=$(jq -r '.[] | tostring | gsub("^\\s+|\\s+$"; "")' config/servtd_attr.json)
SERVTD_ATTR=$(printf '0x%016x' "$SERVTD_ATTR")
hashes="[]"
expectations=()
for target in "${TARGETS[@]}"; do
    read -r variant image svn <<<"$target"
    file="$variant/$image.$EXT"
    info_hash=$(servtd_hash "$variant" "$IMG/$file")
    [[ $info_hash == "$(servtd_hash "$variant" "$BOOTSTRAP/$file")" ]] ||
        die "SERVTD_INFO_HASH of $file changed after enrolling the mapping"
    final_hash=$(servtd_hash "$variant" "$IMG/$file" --calc-servtd-hash)
    hashes=$(jq --arg image "images/$file" --argjson isvsvn "$svn" --arg attr "$SERVTD_ATTR" \
        --arg info "$info_hash" --arg hash "$final_hash" \
        '. + [{image: $image, isvsvn: $isvsvn, servtdAttr: $attr, servtdInfoHash: $info, servtdHash: $hash}]' \
        <<<"$hashes")
    expectations+=(--expect-servtd-info-hash "$info_hash=$svn")
done
for svn in 1 2; do
    "$TOOLS/migtd-policy-verifier" --policy "$POL/policy_v2_svn$svn.json" \
        --cert-chain "$POL/policy_issuer_chain.pem" \
        --servtd-tcb-mapping "$POL/tcb_mapping_signed.json" \
        --servtd-attr "$SERVTD_ATTR" "${expectations[@]}"
done
jq . <<<"$hashes" >"$OUT/hashes.json"

{
    echo "MigTD: $(git rev-parse HEAD) ($(git describe --always --dirty))"
    git submodule status
    echo "Toolchain: $(rustc --version)"
    echo "Variants: $VARIANTS"
    echo "cargo image args: ${IMAGE_ARGS[*]}"
    echo "Collateral: $POL/collateral.json"
    echo "Manifest: $MANIFEST"
    cat "$MANIFEST"
} >"$OUT/build_info.txt"
rm -rf "$BOOTSTRAP"

log "Done: $OUT"
jq -r '.[] | "\(.image)  isvsvn \(.isvsvn)  SERVTD_ATTR \(.servtdAttr)  SERVTD_INFO_HASH \(.servtdInfoHash)"' "$OUT/hashes.json"
