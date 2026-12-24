# -*- coding: utf-8 -*-
#
# Copyright (c) nexB Inc. and others. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
# See https://github.com/aboutcode-org/binary-inspector for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

from binary_inspector import binary


def test_macho_metadata_without_symtab_symbols_has_no_symbols():
    result = binary.collect_and_parse_macho_symbols_from_data(macho_metadata={"other": 1})
    assert result == {"macho_symbols": []}


def test_winpe_metadata_without_symtab_symbols_or_imports_has_no_symbols():
    result = binary.collect_and_parse_winpe_symbols_from_data(winpe_metadata={"other": 1})
    assert result == {"winpe_symbols": []}


def test_symbol_entries_without_a_short_name_are_skipped():
    metadata = {"symtab_symbols": [{"name": "no_short_name"}, {"short_name": "NSWindowController"}]}
    result = binary.collect_and_parse_macho_symbols_from_data(macho_metadata=metadata)
    assert result == {"macho_symbols": ["NSWindowController"]}
