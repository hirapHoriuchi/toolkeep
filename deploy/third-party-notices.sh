#!/bin/sh
# Regenerates THIRD_PARTY_NOTICES: the licenses of the Go standard library and modules
# compiled into the toolkeep binary, and of the npm packages bundled into the admin
# console. Run it after changing go.mod or web/package-lock.json and commit the result;
# CI fails while the file is out of date. Only Docker is needed: the script runs itself
# again inside the Go and Node images the Dockerfile builds with, so the dependencies
# listed are exactly the ones that are built.
#
# It fails on a dependency without a license file, with a license it does not
# recognise, or with a copyleft license (GPL, LGPL, AGPL, MPL), which needs a decision
# before it is shipped.
set -eu

# classify prints the licenses found in the given files, joined with AND.
classify() {
	if grep -qiE 'GNU (AFFERO |LESSER )?GENERAL PUBLIC LICENSE|Mozilla Public License' "$@"; then
		echo "copyleft license in $*: review it before shipping this dependency" >&2
		return 1
	fi
	found=
	if grep -q 'Apache License' "$@"; then found="$found Apache-2.0"; fi
	if grep -q 'Permission is hereby granted, free of charge' "$@"; then found="$found MIT"; fi
	if grep -q 'Redistribution and use in source and binary forms' "$@"; then
		if grep -qiE 'neither the name|names of (its|the) contributors' "$@"; then
			found="$found BSD-3-Clause"
		else
			found="$found BSD-2-Clause"
		fi
	fi
	if grep -q 'Permission to use, copy, modify, and/or distribute' "$@"; then found="$found ISC"; fi
	if [ -z "$found" ]; then
		echo "unrecognised license in $*" >&2
		return 1
	fi
	echo $found | sed 's/ / AND /g'
}

# licenseFiles lists the license and notice files at the top of a package directory.
licenseFiles() {
	find "$1" -maxdepth 1 -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'notice*' \) | sort
}

# entry records one component under /out/$part: a line for the summary, and the full
# text of its license and notice files.
entry() {
	name=$1 version=$2
	shift 2
	license=$(classify "$@")
	echo "- $name $version ($license)" >>"/out/$part.summary"
	{
		echo
		echo "================================================================================"
		echo "$name $version"
		echo "License: $license"
		for f in "$@"; do
			echo
			echo "--- ${f##*/}"
			echo
			# Carriage returns are dropped so the file is the same wherever it is made.
			tr -d '\r' <"$f"
			if [ -n "$(tail -c1 "$f")" ]; then echo; fi
		done
	} >>"/out/$part.texts"
}

# goModules runs in the Go image: the standard library, then every module the binary
# imports for the platforms it is built for.
goModules() {
	cd /src
	export CGO_ENABLED=0 GOOS=linux GOFLAGS=-buildvcs=false
	release=$(go env GOVERSION | sed 's/^go\([0-9]*\.[0-9]*\).*/\1/')
	entry "Go standard library and runtime" "$release" "$(go env GOROOT)/LICENSE"
	go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/toolkeep |
		sort -u | while read -r path version dir; do
		files=$(licenseFiles "$dir")
		if [ -z "$files" ]; then
			echo "no license file in $path" >&2
			exit 1
		fi
		# shellcheck disable=SC2086 # one file name per word; none contain spaces
		entry "$path" "$version" $files
	done
}

# npmPackages runs in the Node image: the packages installed without development
# dependencies, which are the ones Vite bundles into the admin console.
npmPackages() {
	mkdir -p /tmp/web
	cd /tmp/web
	cp /src/web/package.json /src/web/package-lock.json .
	npm ci --omit=dev --ignore-scripts --no-audit --no-fund --no-update-notifier --loglevel=error >/dev/null
	node -e '
		const lock = require("./package-lock.json");
		for (const [dir, p] of Object.entries(lock.packages)) {
			if (dir && !p.dev && !p.devOptional) console.log(dir, p.version);
		}' | while read -r dir version; do
		files=$(licenseFiles "$dir")
		if [ -z "$files" ]; then
			echo "no license file in $dir" >&2
			exit 1
		fi
		# shellcheck disable=SC2086 # one file name per word; none contain spaces
		entry "${dir#node_modules/}" "$version" $files
	done
}

case ${1:-} in
go)
	part=go
	goModules
	exit
	;;
npm)
	part=npm
	npmPackages
	exit
	;;
esac

cd "$(dirname "$0")/.."
goImage=$(sed -n 's/^FROM .*\(golang:[^ ]*\) AS build$/\1/p' Dockerfile)
nodeImage=$(sed -n 's/^FROM .*\(node:[^ ]*\) AS ui$/\1/p' Dockerfile)
baseImage=$(awk '$1 == "FROM" { image = $2 } END { print image }' Dockerfile)
if [ -z "$goImage" ] || [ -z "$nodeImage" ] || [ -z "$baseImage" ]; then
	echo "could not read the build images from the Dockerfile" >&2
	exit 1
fi

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
chmod 777 "$out"
docker run --rm -v "$PWD:/src:ro" -v "$out:/out" "$goImage" sh /src/deploy/third-party-notices.sh go
docker run --rm -v "$PWD:/src:ro" -v "$out:/out" "$nodeImage" sh /src/deploy/third-party-notices.sh npm

{
	cat <<EOF
THIRD-PARTY NOTICES

Toolkeep is licensed under the Apache License, Version 2.0 (see LICENSE). The toolkeep
binary and container image also contain the third-party software listed below: the Go
standard library and the Go modules compiled into the binary, and the npm packages
bundled into the admin console. Their license and notice files follow in full.

The container image is based on $baseImage, which carries
the copyright notices of its own packages under /usr/share/doc.

This file is generated by deploy/third-party-notices.sh; do not edit it by hand.

Components
==========

EOF
	cat "$out/go.summary" "$out/npm.summary"
	cat "$out/go.texts" "$out/npm.texts"
} >THIRD_PARTY_NOTICES
echo "wrote THIRD_PARTY_NOTICES"
