# Build, test, and package the M5.9.2 toolkit.
#
#   make                  test + extension
#   make test             m5tools pytest
#   make extension        Ghidra extension zip in ghidra-extension/dist/
#   make ghidra           download GHIDRA_VERSION into build/ghidra
#
# GHIDRA_INSTALL_DIR: an existing Ghidra install. If unset, Gradle falls back to
# ~/.gradle/gradle.properties. `make GHIDRA_INSTALL_DIR=download` uses build/ghidra.

SHELL := /bin/bash

GHIDRA_VERSION ?= 12.2
GHIDRA_DL := build/ghidra/ghidra_$(GHIDRA_VERSION)_PUBLIC
ifeq ($(GHIDRA_INSTALL_DIR),download)
override GHIDRA_INSTALL_DIR := $(CURDIR)/$(GHIDRA_DL)
EXTENSION_DEPS := $(GHIDRA_DL)/support/buildExtension.gradle
endif
# The Gradle JVM is the Windows JDK. A Cygwin path in -P is not a path it can open.
ifeq ($(shell uname -o 2>/dev/null),Cygwin)
ifneq ($(GHIDRA_INSTALL_DIR),)
override GHIDRA_INSTALL_DIR := $(shell cygpath -m '$(GHIDRA_INSTALL_DIR)')
endif
endif

VERSION ?= $(patsubst v%,%,$(shell git describe --tags --match 'v[0-9]*' --dirty --always 2>/dev/null))

PYTHON ?= python3
VENV := tools/m5tools/.venv

.PHONY: all test extension ghidra version clean help

all: test extension

$(VENV)/.installed: tools/m5tools/pyproject.toml
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/python -m pip install -q --upgrade pip
	$(VENV)/bin/pip install -q -e "tools/m5tools[dev]"
	touch $@

test: $(VENV)/.installed
	$(VENV)/bin/pytest -q tools/m5tools

extension: $(EXTENSION_DEPS)
	cd ghidra-extension && ./gradlew -q buildExtension -PM5_VERSION=$(VERSION) \
		$(if $(GHIDRA_INSTALL_DIR),-PGHIDRA_INSTALL_DIR=$(GHIDRA_INSTALL_DIR))
	@ls ghidra-extension/dist/M5Ghidra-$(VERSION)-*.zip

ghidra: $(GHIDRA_DL)/support/buildExtension.gradle

$(GHIDRA_DL)/support/buildExtension.gradle:
	mkdir -p build/ghidra
	url=$$(curl -fsSL $${GITHUB_TOKEN:+-H "Authorization: Bearer $$GITHUB_TOKEN"} \
		https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/tags/Ghidra_$(GHIDRA_VERSION)_build \
		| grep -o 'https://[^"]*/ghidra_$(GHIDRA_VERSION)_PUBLIC_[0-9]*\.zip' | head -1) && \
	test -n "$$url" && curl -fsSL -o build/ghidra/ghidra.zip "$$url"
	unzip -q -o build/ghidra/ghidra.zip -d build/ghidra
	rm build/ghidra/ghidra.zip
	touch $@

version:
	@echo $(VERSION)

clean:
	rm -rf ghidra-extension/build ghidra-extension/dist tools/m5tools/.venv

help:
	@sed -n '3,8p' Makefile
