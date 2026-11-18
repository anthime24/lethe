# SPDX-License-Identifier: Apache-2.0
#
# Léthé -- isolated web pentest toolbox (v1 web subset).
#
# This container is the only place where real target values ever appear. Everything it
# needs is baked in at build time, so it works with --network none:
#   - ProjectDiscovery: nuclei, naabu, httpx, katana, subfinder   (pinned release binaries)
#   - ffuf, feroxbuster                                           (pinned release binaries)
#   - nmap, sqlmap, whatweb, wafw00f                              (Debian packages)
#   - nuclei-templates, SecLists (trimmed subset)                 (pinned release tarballs)
# The tool list, versions and sha256 pins live in tools.list, the single source of truth.
#
# Supply-chain posture: downloaded artifacts are pinned and sha256-verified (integrity,
# trust-on-first-use of the bytes seen at pin time) -- NOT signature-authenticated; no
# publisher signature is checked. The baked nuclei-templates and wordlists are root-owned
# and read-only for the toolbox user, and nuclei's auto-update is disabled, so no run can
# silently replace the pinned set.
#
# Licensing: Léthé's own files (this Dockerfile, tools.list) are Apache-2.0. The image
# aggregates third-party tools and data under their own licenses (e.g. GPL, NPSL, MIT).
#
# Build:  docker build -t lethe-toolbox:dev toolbox/
# Target architecture: linux/amd64 only (both stages are pinned to it: the sha256 pins in
# tools.list are for the amd64 archives, so an arm64 host must not build a mismatched image).

# Base pinned by digest (Debian 13 "trixie", slim). Refresh tag and digest together.
# BuildKit's FromPlatformFlagConstDisallowed lint warning on the FROM lines below is expected:
# hard-pinning the platform is the point (see above).
ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2


# ---------------------------------------------------------------------------------------
# Stage 1 -- download and verify every non-apt entry of tools.list.
# Nothing from this stage reaches the final image except the verified payloads in /out.
# ---------------------------------------------------------------------------------------
FROM --platform=linux/amd64 ${DEBIAN_IMAGE} AS fetch

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*

COPY tools.list /tmp/tools.list

# The cache mount only avoids re-downloading archives across builds (SecLists is ~700 MB);
# every archive is hashed against its pinned sha256 on every build, cached or not.
RUN --mount=type=cache,target=/dl,sharing=locked <<'EOF'
set -eu
mkdir -p /out/bin /out/trees
grep -vE '^[[:space:]]*(#|$)' /tmp/tools.list > /tmp/entries

while read -r kind name version sha256 url; do
    [ "$kind" = apt ] && continue
    archive="/dl/${sha256}"
    if ! echo "${sha256}  ${archive}" | sha256sum -c --status 2>/dev/null; then
        curl --fail --silent --show-error --location --retry 3 \
            --proto '=https' --tlsv1.2 --output "${archive}" "${url}"
    fi
    echo "${sha256}  ${archive}" | sha256sum -c -
    case "$kind" in
        bin-zip) unzip -q -o "${archive}" "${name}" -d /out/bin ;;
        bin-tgz) tar -xzf "${archive}" -C /out/bin "${name}" ;;
        tree)
            mkdir -p "/out/trees/${name}"
            tar -xzf "${archive}" -C "/out/trees/${name}" --strip-components=1
            ;;
        *) echo "tools.list: unknown kind '${kind}' for ${name}" >&2; exit 1 ;;
    esac
    echo "installed ${name} ${version}"
done < /tmp/entries

# Every executable the manifest promises must be there and runnable as a file.
for tool in $(awk '$1 ~ /^bin-/ { print $2 }' /tmp/entries); do
    test -x "/out/bin/${tool}"
done

# SecLists: keep the wordlists a web engagement uses, drop the multi-GB remainder
# (leaked-password dumps, user-agent corpora, web shells, miscellany) and any file > 10 MB.
cd /out/trees/seclists
rm -rf Ai Miscellaneous Web-Shells .bin .github Fuzzing/User-Agents
find Passwords -mindepth 1 -maxdepth 1 ! -name Common-Credentials -exec rm -rf {} +
find . -type f -size +10M -delete

# nuclei-templates: repository plumbing is not needed at runtime.
rm -rf /out/trees/nuclei-templates/.github

# Data trees are shipped root-owned and never group/other-writable.
chmod -R go-w /out/trees /out/bin
EOF


# ---------------------------------------------------------------------------------------
# Stage 2 -- the toolbox image.
# ---------------------------------------------------------------------------------------
FROM --platform=linux/amd64 ${DEBIAN_IMAGE} AS toolbox

# No org.opencontainers.image.licenses label on purpose: the image bundles third-party tools
# under their own licenses, so a single SPDX expression would be inaccurate.
LABEL org.opencontainers.image.title="lethe-toolbox" \
      org.opencontainers.image.description="Isolated web pentest toolbox for Léthé (v1 web subset); bundles third-party tools under their own licenses"

ENV DEBIAN_FRONTEND=noninteractive

# Debian packages named in tools.list (kind "apt"). ca-certificates lets the HTTP tools
# validate TLS on the targets they are pointed at.
COPY tools.list /tmp/tools.list
RUN set -eu; \
    packages="$(awk '$1 == "apt" { print $2 }' /tmp/tools.list)"; \
    apt-get update; \
    # shellcheck disable=SC2086  # word splitting of the package list is intended
    apt-get install -y --no-install-recommends ca-certificates ${packages}; \
    rm -rf /var/lib/apt/lists/* /tmp/tools.list

COPY --from=fetch /out/bin/ /usr/local/bin/
COPY --from=fetch /out/trees/seclists/ /usr/share/seclists/

# Unprivileged by default. Raw-socket scans (nmap -sS, naabu SYN) need root plus NET_RAW:
# the orchestrator can opt in per run with --user 0 --cap-add NET_RAW. Connect scans work as-is.
RUN useradd --create-home --uid 10001 --shell /bin/bash toolbox \
    && mkdir /work \
    && chown toolbox:toolbox /work

# Pinned templates at nuclei's default location ($HOME/nuclei-templates): no first-run download.
# Deliberately root-owned (no --chown) so the toolbox user cannot modify the checksum-pinned set.
# Residual: the location depends on $HOME, so a caller running --user <other uid> gets another
# HOME and no templates; the executor / run profile must keep the toolbox user (or mount its own).
COPY --from=fetch /out/trees/nuclei-templates/ /home/toolbox/nuclei-templates/

# Disable nuclei's automatic update check in the default config it reads for this user.
# Without it, a run with network access fetches unverified upstream templates, overwrites the
# pinned set and makes an unsolicited outbound call. The config directory stays writable by the
# toolbox user (nuclei keeps state there); the config file itself is root-owned.
# .nuclei-ignore is the default exclusion list nuclei would otherwise copy from the repository
# on update; seed it from the pinned templates so offline runs apply it (and do not log an error).
RUN install -d -o toolbox -g toolbox -m 0700 /home/toolbox/.config /home/toolbox/.config/nuclei \
    && printf '%s\n' \
        '# Baked by lethe-toolbox: never auto-update the pinned nuclei-templates.' \
        'disable-update-check: true' \
        > /home/toolbox/.config/nuclei/config.yaml \
    && cp /home/toolbox/nuclei-templates/.nuclei-ignore /home/toolbox/.config/nuclei/.nuclei-ignore \
    && chmod 0644 /home/toolbox/.config/nuclei/config.yaml /home/toolbox/.config/nuclei/.nuclei-ignore

USER toolbox
WORKDIR /work
CMD ["bash"]
