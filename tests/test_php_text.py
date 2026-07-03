"""Tests for the low-level PHP text scanner."""

from __future__ import annotations

from agent.wordpress.php_text import (
    find_block_end,
    find_matching,
    iter_calls,
    split_top_level_args,
    unquote,
)


def test_find_block_end_skips_braces_in_strings():
    src = "{ $x = '}'; $y = \"}}\"; }"
    end = find_block_end(src, 0)
    assert end == len(src)


def test_find_block_end_handles_nested_blocks():
    src = "{ if (true) { a(); } b(); }"
    assert find_block_end(src, 0) == len(src)


def test_find_matching_parens():
    src = "(a, b(c, d), e)"
    assert find_matching(src, 0, "(", ")") == len(src) - 1


def test_split_top_level_args_respects_nesting():
    args = split_top_level_args("'hook', array('a' => 1, 'b' => 2), 10")
    assert args == ["'hook'", "array('a' => 1, 'b' => 2)", "10"]


def test_split_top_level_args_ignores_comma_in_string():
    args = split_top_level_args("'a,b', 'c'")
    assert args == ["'a,b'", "'c'"]


def test_iter_calls_extracts_args():
    src = "add_action('wp_ajax_x', 'handler', 10, 2); other();"
    calls = list(iter_calls(src, "add_action"))
    assert len(calls) == 1
    _, args, _ = calls[0]
    assert args == ["'wp_ajax_x'", "'handler'", "10", "2"]


def test_unquote():
    assert unquote("'foo'") == "foo"
    assert unquote('"bar"') == "bar"
    assert unquote("baz") == "baz"
