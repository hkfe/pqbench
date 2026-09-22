"""Tests for the dashboard page ``pqbench/dashboard/static/index.html`` (DASHBOARD-DESIGN §8.4).

No browser is available, so the page is checked as a document: it is parsed with
:mod:`html.parser`, and the structural contract (ids, one title, zero external resources), the
palette (the six categorical hexes and the four status hexes), the theme mechanics (one
``prefers-color-scheme: dark`` block plus the ``data-theme`` scope and the ``?theme=`` stamp), chart
A's median/tail metric toggle (its control, the strings and the band that follow the selection, and
the ``?metric=`` seed) and the data-viz rules that survive in source form (percentiles only, never
an average; ``textContent`` only; a table twin and a tooltip per chart) are asserted here.

The inline script also gets a bracket-balance pass (:class:`JsBalanceCheck`), the only syntax guard
available without a JavaScript engine.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Final

import pytest

REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent

#: The page, addressed without importing the dashboard package (W2 owns ``page_path``).
PAGE_FILE: Final[Path] = REPO_ROOT / "pqbench" / "dashboard" / "static" / "index.html"

#: Ids the page must expose exactly once each (DASHBOARD-DESIGN §8.2).
REQUIRED_IDS: Final[tuple[str, ...]] = (
    "header",
    "status-pill",
    "db-path",
    "last-refresh",
    "hero",
    "legend",
    "emulation",
    "filters",
    "f-loss",
    "f-cert",
    "f-depth",
    "chart-a",
    "chart-b",
    "chart-c",
    "feed",
    "footer",
    "empty-state",
)

#: Categorical slots 1-3, light then dark (== ``pqbench.codenames`` colours).
SERIES_HEXES: Final[tuple[str, ...]] = (
    "#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#8a5cd8", "#d6337f",  # light: palette slots 1-6
    "#3987e5", "#d95926", "#199e70", "#c98500", "#9b6ee6", "#e04a8f",  # dark: the same six slots
)

#: Status palette; never themed, only ever paired with an icon or a word.
STATUS_HEXES: Final[tuple[str, ...]] = ("#0ca30c", "#fab219", "#ec835a", "#d03b3b")

#: Chart chrome and ink of the data-viz palette reference, light then dark.
CHROME_HEXES: Final[tuple[str, ...]] = (
    "#fcfcfb",
    "#f9f9f7",
    "#0b0b0b",
    "#52514e",
    "#898781",
    "#e1e0d9",
    "#c3c2b7",
    "#1a1a19",
    "#0d0d0d",
    "#ffffff",
    "#2c2c2a",
    "#383835",
)

#: Selectors allowed to carry ``font-variant-numeric: tabular-nums`` (tables and axis ticks only).
TABULAR_SELECTOR_HINTS: Final[tuple[str, ...]] = ("table", ".tick")

#: Top-level keys of the JSON snapshot (DASHBOARD-DESIGN §4.3).
STATE_KEYS: Final[tuple[str, ...]] = ("run", "progress", "emulation", "cells", "bytes", "feed", "server", "boundary")


class _PageParser(HTMLParser):
    """Collects tags, attributes, element ids and the ``<style>`` / ``<script>`` texts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.attributes: list[tuple[str, dict[str, str | None]]] = []
        self.ids: Counter[str] = Counter()
        self.styles: list[str] = []
        self.scripts: list[str] = []
        self.json_blocks: list[str] = []
        self.titles: list[str] = []
        self._stack: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        mapping: dict[str, str | None] = dict(attrs)
        self.tags.append(tag)
        self.attributes.append((tag, mapping))
        element_id = mapping.get("id")
        if element_id:
            self.ids[element_id] += 1
        self._stack.append((tag, mapping))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self._stack.pop()

    def handle_endtag(self, tag: str) -> None:
        while self._stack:
            open_tag, _ = self._stack.pop()
            if open_tag == tag:
                break

    def handle_data(self, data: str) -> None:
        if not self._stack:
            return
        tag, attrs = self._stack[-1]
        if tag == "style":
            self.styles.append(data)
        elif tag == "script":
            if (attrs.get("type") or "").strip() == "application/json":
                self.json_blocks.append(data)
            else:
                self.scripts.append(data)
        elif tag == "title":
            self.titles.append(data)


@dataclass(frozen=True, slots=True)
class ParsedPage:
    """One parsed rendering of the dashboard page."""

    path: Path
    text: str
    tags: tuple[str, ...]
    attributes: tuple[tuple[str, Mapping[str, str | None]], ...]
    ids: Mapping[str, int]
    style: str
    script: str
    json_blocks: tuple[str, ...]
    titles: tuple[str, ...]

    @classmethod
    def load(cls, path: Path) -> ParsedPage:
        """Parse ``path`` into the immutable view the assertions work against."""
        text = path.read_text(encoding="utf-8")
        parser = _PageParser()
        parser.feed(text)
        parser.close()
        return cls(
            path=path,
            text=text,
            tags=tuple(parser.tags),
            attributes=tuple((tag, dict(attrs)) for tag, attrs in parser.attributes),
            ids=dict(parser.ids),
            style="\n".join(parser.styles),
            script="\n".join(parser.scripts),
            json_blocks=tuple(parser.json_blocks),
            titles=tuple(parser.titles),
        )

    def attrs_of(self, tag: str) -> tuple[Mapping[str, str | None], ...]:
        """Every attribute mapping seen on ``tag``."""
        return tuple(attrs for name, attrs in self.attributes if name == tag)


class JsBalanceCheck:
    """Bracket-balance pass over JavaScript, skipping strings, comments and regex literals."""

    _REGEX_PREFIX: Final[str] = "(,=:[!&|?{};"
    _PAIRS: Final[Mapping[str, str]] = {")": "(", "]": "[", "}": "{"}

    def __init__(self, source: str) -> None:
        self._source = source

    def problems(self) -> tuple[str, ...]:
        """Human-readable complaints; empty when the script is balanced."""
        source = self._source
        issues: list[str] = []
        stack: list[tuple[str, int]] = []
        index = 0
        line = 1
        previous = ""
        size = len(source)
        while index < size:
            char = source[index]
            if char == "\n":
                line += 1
                index += 1
                continue
            pair = source[index : index + 2]
            if pair == "//":
                newline = source.find("\n", index)
                index = size if newline < 0 else newline
                continue
            if pair == "/*":
                end = source.find("*/", index + 2)
                if end < 0:
                    issues.append(f"unterminated block comment at line {line}")
                    break
                line += source.count("\n", index, end)
                index = end + 2
                continue
            if char in "\"'`":
                index, line, closed = self._skip_string(source, index, line)
                if not closed:
                    issues.append(f"unterminated string at line {line}")
                    break
                continue
            if char == "/" and previous in self._REGEX_PREFIX:
                index, closed = self._skip_regex(source, index)
                if not closed:
                    issues.append(f"unterminated regex at line {line}")
                    break
                continue
            if char in "([{":
                stack.append((char, line))
            elif char in ")]}":
                if not stack:
                    issues.append(f"stray {char!r} at line {line}")
                elif stack[-1][0] != self._PAIRS[char]:
                    opener, opened_at = stack.pop()
                    issues.append(f"{char!r} at line {line} closes {opener!r} from line {opened_at}")
                else:
                    stack.pop()
            if not char.isspace():
                previous = char
            index += 1
        issues.extend(f"unclosed {opener!r} opened at line {opened_at}" for opener, opened_at in stack)
        return tuple(issues)

    @staticmethod
    def _skip_string(source: str, index: int, line: int) -> tuple[int, int, bool]:
        quote = source[index]
        cursor = index + 1
        while cursor < len(source):
            char = source[cursor]
            if char == "\\":
                cursor += 2
                continue
            if char == quote:
                return cursor + 1, line + source.count("\n", index, cursor), True
            if char == "\n" and quote != "`":
                return cursor, line, False
            cursor += 1
        return cursor, line, False

    @staticmethod
    def _skip_regex(source: str, index: int) -> tuple[int, bool]:
        cursor = index + 1
        while cursor < len(source):
            char = source[cursor]
            if char == "\\":
                cursor += 2
                continue
            if char == "/":
                return cursor + 1, True
            if char == "\n":
                return cursor, False
            cursor += 1
        return cursor, False


@pytest.fixture(scope="module")
def page() -> ParsedPage:
    """The parsed dashboard page."""
    assert PAGE_FILE.is_file(), f"page missing: {PAGE_FILE}"
    return ParsedPage.load(PAGE_FILE)


def _rule_selector(style: str, declaration_index: int) -> str:
    """The selector text immediately preceding the rule block containing ``declaration_index``."""
    brace = style.rfind("{", 0, declaration_index)
    start = max(style.rfind("}", 0, brace), style.rfind("{", 0, brace)) + 1
    return style[start:brace].strip()


# --------------------------------------------------------------------------- document structure


def test_page_path_matches_the_dashboard_package(page: ParsedPage) -> None:
    """``pqbench.dashboard.page_path()`` (when importable) points at the very same file."""
    dashboard = pytest.importorskip("pqbench.dashboard")
    resolved = Path(str(dashboard.page_path())).resolve()
    assert resolved == page.path.resolve()


def test_single_title(page: ParsedPage) -> None:
    assert page.tags.count("title") == 1
    assert page.titles == ("pqbench · live",)


def test_doctype_lang_and_viewport(page: ParsedPage) -> None:
    assert page.text.lstrip().lower().startswith("<!doctype html>")
    html_attrs = page.attrs_of("html")
    assert html_attrs and html_attrs[0].get("lang") == "en"
    viewports = [attrs for attrs in page.attrs_of("meta") if attrs.get("name") == "viewport"]
    assert len(viewports) == 1
    assert "width=device-width" in (viewports[0].get("content") or "")


def test_required_ids_appear_exactly_once(page: ParsedPage) -> None:
    missing = [name for name in REQUIRED_IDS if page.ids.get(name, 0) != 1]
    assert not missing, f"ids not present exactly once: {missing} (seen: {page.ids})"


def test_single_style_and_script_block(page: ParsedPage) -> None:
    assert page.tags.count("style") == 1
    assert page.tags.count("script") == 1
    assert page.script.strip().startswith("(function ()")
    assert '"use strict"' in page.script


def test_layout_sections_in_dom_order(page: ParsedPage) -> None:
    """Sections follow the §8.2 order: header, empty state, hero ... feed, footer."""
    order = [
        attrs["id"]
        for _tag, attrs in page.attributes
        if attrs.get("id") in REQUIRED_IDS
    ]
    expected = [
        "header",
        "status-pill",
        "db-path",
        "last-refresh",
        "empty-state",
        "hero",
        "legend",
        "emulation",
        "filters",
        "f-loss",
        "f-cert",
        "f-depth",
        "chart-a",
        "chart-b",
        "chart-c",
        "feed",
        "footer",
    ]
    assert order == expected


# --------------------------------------------------------------------------- zero external resources


def test_no_link_elements(page: ParsedPage) -> None:
    assert "link" not in page.tags


def test_no_external_script(page: ParsedPage) -> None:
    for attrs in page.attrs_of("script"):
        assert "src" not in attrs, f"external script: {attrs}"


def test_no_remote_urls_in_attributes(page: ParsedPage) -> None:
    for tag, attrs in page.attributes:
        for name, value in attrs.items():
            if not value:
                continue
            assert "http://" not in value and "https://" not in value, f"<{tag} {name}={value!r}>"


def test_no_inline_event_handlers(page: ParsedPage) -> None:
    for tag, attrs in page.attributes:
        offenders = [name for name in attrs if name.startswith("on")]
        assert not offenders, f"<{tag}> carries {offenders}"


def test_style_loads_nothing(page: ParsedPage) -> None:
    assert "@import" not in page.style
    assert "url(" not in page.style


def test_no_iframe_or_image_elements(page: ParsedPage) -> None:
    for tag in ("iframe", "img", "object", "embed"):
        assert tag not in page.tags


def test_json_script_blocks_are_valid(page: ParsedPage) -> None:
    """The page embeds no configuration block; any JSON block that exists must parse."""
    for block in page.json_blocks:
        json.loads(block)
    assert page.json_blocks == ()


# --------------------------------------------------------------------------- palette and theme


def test_series_hexes_present_in_style(page: ParsedPage) -> None:
    for hex_code in SERIES_HEXES:
        assert hex_code in page.style, f"missing categorical hex {hex_code}"


def test_status_hexes_present_in_style(page: ParsedPage) -> None:
    for hex_code in STATUS_HEXES:
        assert hex_code in page.style, f"missing status hex {hex_code}"


def test_chrome_and_ink_hexes_present_in_style(page: ParsedPage) -> None:
    for hex_code in CHROME_HEXES:
        assert hex_code in page.style, f"missing chrome hex {hex_code}"


def test_light_palette_lives_on_bare_root(page: ParsedPage) -> None:
    root_block = re.search(r":root\s*\{(.*?)\}", page.style, re.S)
    assert root_block is not None
    body = root_block.group(1)
    for token in ("--page:", "--surface:", "--ink:", "--grid:", "--axis:", "--s1:", "--s2:", "--s3:", "--good:"):
        assert token in body, f"{token} is not defined on :root"


def test_dark_media_query_appears_once(page: ParsedPage) -> None:
    assert page.text.count("prefers-color-scheme: dark") == 1
    assert "@media (prefers-color-scheme: dark)" in page.style


def test_dark_steps_declared_under_both_scopes(page: ParsedPage) -> None:
    """palette.md: the media query carries a ``:not([data-theme="light"])`` guard, and an
    explicit ``[data-theme="dark"]`` scope repeats the same steps, so a stamp wins both ways."""
    assert ':root:where(:not([data-theme="light"]))' in page.style
    assert ':root[data-theme="dark"]' in page.style
    for hex_code in ("#3987e5", "#d95926", "#199e70", "#0d0d0d", "#1a1a19"):
        assert page.style.count(hex_code) >= 2, f"{hex_code} is declared in only one dark scope"


def test_theme_query_parameter_stamps_the_root(page: ParsedPage) -> None:
    assert 'PARAMS.get("theme")' in page.script
    assert 'setAttribute("data-theme"' in page.script
    assert '"dark"' in page.script and '"light"' in page.script


def test_series_colour_comes_from_the_api_codenames(page: ParsedPage) -> None:
    assert "color_dark" in page.script and "color_light" in page.script
    assert "--is-dark" in page.style and "--is-dark" in page.script


def test_tabular_nums_only_on_tables_and_axis_ticks(page: ParsedPage) -> None:
    for match in re.finditer(r"font-variant-numeric:\s*tabular-nums", page.style):
        selector = _rule_selector(page.style, match.start())
        assert any(hint in selector for hint in TABULAR_SELECTOR_HINTS), f"tabular figures on {selector!r}"


def test_system_sans_only(page: ParsedPage) -> None:
    assert "system-ui" in page.style
    assert "serif" not in page.style.replace("sans-serif", "")


# --------------------------------------------------------------------------- data-viz rules


def test_no_average_wording_anywhere(page: ParsedPage) -> None:
    """Medians and percentiles only: the word must not occur, in any case."""
    assert re.search(r"\bmeans?\b", page.text, re.I) is None


def test_emulation_table_shows_the_reply_line_resolution(page: ParsedPage) -> None:
    """The measured median is quantised by ping; the page states the resolution instead of implying none."""
    assert "reply res (ms)" in page.script  # its own column beside the median
    assert "rtt_quantum_ms" in page.script  # read from the payload, not guessed from the RTT
    assert "function quantumText(" in page.script
    assert "print fewer decimals as the RTT grows" in page.script  # the note under the table


def test_percentile_keys_are_used(page: ParsedPage) -> None:
    for key in ("p25", "p50", "p75", "p95"):
        assert key in page.script, f"percentile {key} unused"


def test_text_is_inserted_as_text(page: ParsedPage) -> None:
    assert "textContent" in page.script
    assert "innerHTML" not in page.text
    assert "insertAdjacentHTML" not in page.text


def test_status_words_ride_beside_the_status_colours(page: ParsedPage) -> None:
    for word in ("pass", "fail", "pending"):
        assert word in page.script, f"status word {word!r} missing from the script"
    assert "\u2713" in page.script and "\u2717" in page.script


def test_mark_specs(page: ParsedPage) -> None:
    """2px lines, r>=4 markers with a surface ring, <=24px columns, 4px rounded data-end."""
    assert '"stroke-width": 2' in page.script
    assert "r: 4" in page.script
    assert 'stroke: "var(--surface)", "stroke-width": 2' in page.script
    assert "Math.min(24," in page.script
    assert "columnPath(" in page.script and "radius" in page.script
    assert "var(--band-alpha)" in page.script


def test_hairline_grid_is_solid(page: ParsedPage) -> None:
    assert 'stroke: "var(--grid)", "stroke-width": 1' in page.script
    assert "stroke-dasharray" not in page.script


def test_every_chart_is_labelled_and_has_a_tooltip_and_a_table_twin(page: ParsedPage) -> None:
    """Charts A and B are overlays and carry a legend; chart C's small multiples are
    single-series facets, so each is direct-labelled by a swatch + codename in its own
    heading (marks-and-anatomy: a one-swatch legend box restates the title)."""
    assert page.script.count('mountTwins(body, "') == 3
    assert page.script.count("keysRow(") >= 2
    assert "head.appendChild(swatchNode(color))" in page.script
    assert "table-toggle" in page.script and "table-toggle" in page.style
    assert "table-view" in page.script and ".table-view" in page.style
    assert page.script.count("tip.show(") >= 3


def test_line_chart_has_a_crosshair_and_hit_targets(page: ParsedPage) -> None:
    """interaction.md: the crosshair snaps to the nearest x, so the hit bands run from
    midpoint to midpoint and tile the plot - a uniform width on an unevenly spaced axis
    overlaps the closest pair and leaves the widest gap with no target at all."""
    assert "crosshair" in page.script
    assert "var lo = i === 0 ? 0 : (pxs[i - 1] + px) / 2;" in page.script
    assert "var hi = i === xs.length - 1 ? iw : (px + pxs[i + 1]) / 2;" in page.script
    assert "bandWidth" not in page.script
    assert '"class": "hit", tabindex: "0"' in page.script


def test_keyboard_reaches_the_same_readout_as_hover(page: ParsedPage) -> None:
    assert page.script.count('addEventListener("focus"') >= 3
    assert page.script.count('addEventListener("blur"') >= 3


def test_filters_form_one_row_scoping_charts_a_and_c(page: ParsedPage) -> None:
    assert "#filters { display: flex;" in page.style
    assert "filteredCells(state)" in page.script
    assert page.script.count("filteredCells(state)") >= 2
    chart_b = page.script[page.script.index("function renderChartB") : page.script.index("function renderChartC")]
    assert "filteredCells" not in chart_b, "chart B must stay pooled over every network condition"
    assert "pooled over every network condition" in page.script


def test_empty_states(page: ParsedPage) -> None:
    """The missing-database sentence belongs to ``db_state == "missing"`` (and to an ok
    snapshot with no run); boot and an unreachable server get their own copy."""
    assert "waiting for sweep to start" in page.script
    assert "connecting to the pqbench watch server" in page.script
    assert "cannot reach the pqbench watch server" in page.script
    assert "no measured trials yet (warm-ups only)" in page.script
    assert "no data for this filter" in page.script


def test_chart_b_labels_are_gated_on_a_measured_width(page: ParsedPage) -> None:
    """marks-and-anatomy: a label that will not fit is not drawn. The column pitch is
    fixed at 26px (``colW`` saturates at 24), so a count-based rule collided at every
    width; cap labels degrade to one per group - its tallest column - then to none."""
    assert "labelEveryCap" not in page.script
    assert "function estTextPx(" in page.script
    assert 'capMode === "peak"' in page.script
    assert "shortenTo(" in page.script


def test_axis_precision_is_a_property_of_the_axis(page: ParsedPage) -> None:
    """One precision per axis and per table column, so no two ticks of one axis
    disagree about how many decimals a millisecond has."""
    assert "function axisDigits(" in page.script and "function axisFmt(" in page.script
    chart_a = page.script[page.script.index("function renderChartA") : page.script.index("function renderChartB")]
    assert "fmt.msNum(t)" not in chart_a and "fmt.msNum(v), \"tick\"" not in chart_a
    assert "yFmt(t)" in chart_a and "xFmt(v)" in chart_a


def test_direct_end_labels_only_for_series_that_draw_a_line(page: ParsedPage) -> None:
    """A one-point series has no line end: its leader would be the only line-shaped
    mark in the chart and would read as a trend that is not in the data."""
    assert "series.filter(function (s) { return s.points.length > 1; })" in page.script


# ------------------------------------------------------- chart A's median / tail metric toggle


def _chart_a(page: ParsedPage) -> str:
    """``renderChartA``'s source, the slice every metric assertion is about."""
    return page.script[page.script.index("function renderChartA") : page.script.index("function renderChartB")]


def _metric_table(page: ParsedPage) -> str:
    """The ``METRIC_A`` descriptor literal (both rows, nothing after it)."""
    return page.script[page.script.index("var METRIC_A = {") : page.script.index("var METRIC_A_ORDER")]


def test_chart_a_metric_control_exists_and_is_labelled(page: ParsedPage) -> None:
    """The control is built by ``renderChartA`` (the figure header is rebuilt on every
    poll), so its id cannot be asserted against the static markup the way §8.2's ids
    are - it is asserted in the script, together with its ``<label for>`` and the two
    option labels. A native ``<select>`` is what makes it keyboard operable."""
    assert '"chart-a-metric"' in _chart_a(page), "chart A must build its own metric control"
    assert "function metricControl(" in page.script
    assert 'label.setAttribute("for", id);' in page.script
    assert 'document.createElement("select")' in page.script
    assert '"median (p50)"' in page.script and '"tail (p95)"' in page.script
    assert '"chart-a-metric"' not in page.text[: page.text.index("<script>")], (
        "the control belongs to the figure, not to the static filter row"
    )


def test_chart_a_metric_defaults_to_the_median_and_survives_the_poll(page: ParsedPage) -> None:
    """Default behaviour is unchanged (p50), the choice lives in ``ui`` beside the
    filter state, and ``?metric=`` only seeds it - mirroring the ``?theme=`` hook."""
    assert 'metrics: { a: METRIC_PARAM === "p95" ? "p95" : "p50" }' in page.script
    assert 'var METRIC_PARAM = PARAMS.get("metric");' in page.script
    assert 'var METRIC_A_ORDER = ["p50", "p95"];' in page.script
    assert "ui.metrics[key] = table[select.value]" in page.script


def test_chart_a_tail_mode_renames_everything_it_draws(page: ParsedPage) -> None:
    """Every string the figure shows comes from the selected descriptor, so no caption,
    axis title, aria-label or tooltip header can say "median" over a p95 line."""
    metrics = _metric_table(page)
    for field in ("key:", "option:", "caption:", "axis:", "aria:", "tip:", "band:", "hint:"):
        assert metrics.count(field) == 2, f"{field!r} is not declared for both metrics"
    assert '"95th-percentile handshake time vs configured RTT"' in metrics
    assert '"95th percentile handshake"' in metrics
    assert '"95th percentile handshake time per key-exchange configuration' in metrics
    chart_a = _chart_a(page)
    assert "figureShell(fig, metric.caption" in chart_a
    assert '"aria-label": metric.aria' in chart_a
    assert 'svg.text(0, -6, metric.axis + " (ms)"' in chart_a
    assert 'MIDDOT + " " + metric.tip' in chart_a
    assert "median handshake time vs configured RTT" not in chart_a, "the caption is data now"


def test_chart_a_plots_the_selected_percentile(page: ParsedPage) -> None:
    """The line, the markers, the end labels, the crosshair readout and the tooltip all
    read ``point.value`` - the selected percentile - and a cell without it drops out of
    the series exactly as a null p50 always did."""
    chart_a = _chart_a(page)
    assert "var value = numOrNull(q[metric.key]);" in chart_a
    assert "if (x === null || value === null || !byConfig[c.kex]) { return; }" in chart_a
    assert "y(p.p50)" not in chart_a and "point.p50" not in chart_a and "seen.p50" not in chart_a
    assert chart_a.count("y(p.value)") == 2, "line and markers"
    assert "y(last.value)" in chart_a
    assert "fmt.ms(seen.value)" in chart_a and "fmt.ms(point.value)" in chart_a
    assert "sortKey: point.value" in chart_a


def test_chart_a_band_and_domain_describe_only_what_is_drawn(page: ParsedPage) -> None:
    """A p25-p75 wash around a p95 line would claim a spread the line is not in, so the
    band is median-only and no substitute band is invented; yMax follows the marks."""
    metrics = _metric_table(page)
    assert metrics.count("band: true") == 1 and metrics.count("band: false") == 1
    chart_a = _chart_a(page)
    assert "if (metric.band) { series.forEach(function (s) {" in chart_a
    assert chart_a.count("var(--band-alpha)") == 1, "one band, drawn once, in median mode only"
    assert "yMax = Math.max(yMax, p.value);" in chart_a
    assert "if (metric.band && p.p75 !== null) { yMax = Math.max(yMax, p.p75); }" in chart_a


def test_chart_a_table_twin_keeps_both_percentiles(page: ParsedPage) -> None:
    """Chart A's numbers stay auditable across the switch: p25/p50/p75/p95 are all
    columns in both modes, the unit rides in the header, and the plotted one is named
    there (never in the cells)."""
    chart_a = _chart_a(page)
    assert 'var quantiles = ["p25", "p50", "p75", "p95"];' in chart_a
    assert 'columns.push({ label: s.label + " " + q + (q === metric.key ? UNIT_MS_PLOTTED : UNIT_MS) });' in chart_a
    assert 'var UNIT_MS = " (ms)";' in page.script
    assert 'var UNIT_MS_PLOTTED = " (ms, plotted)";' in page.script
    assert '{ label: "RTT (ms)" }' in chart_a


def test_chart_a_tail_note_appears_only_in_tail_mode(page: ParsedPage) -> None:
    """One muted line, carried by the p95 descriptor alone, so it cannot be read as a
    caption for the median chart."""
    metrics = _metric_table(page)
    assert "hint: null" in metrics
    assert "the tail is where a lost packet turns into a retransmission timeout" in metrics
    assert 'if (metric.hint) { body.appendChild(el("div", "fig-hint", metric.hint)); }' in _chart_a(page)
    assert ".fig-hint { color: var(--muted); font-size: 12px;" in page.style


def test_figure_controls_share_the_header_and_keep_their_focus(page: ParsedPage) -> None:
    """A per-figure view control is not a data filter: the filter row above still scopes
    every chart to one slice, while the metric select changes what this one figure draws
    (charts B and C have no percentile to choose). Rebuilding the header every two
    seconds drops the focus with it, so the shell hands it back by id - otherwise the
    keyboard cannot reach the select's second option at all."""
    assert "function figureShell(fig, caption, key, control)" in page.script
    assert 'var tools = el("div", "fig-tools");' in page.script
    assert "fig.appendChild(cap);" in page.script
    assert ".fig-tools {" in page.style and ".fig-tools select {" in page.style
    assert "var focusedId = document.activeElement ? document.activeElement.id : null;" in page.script
    assert "var again = document.getElementById(focusedId);" in page.script
    filters = page.text[page.text.index('<section id="filters"') : page.text.index('<div class="chart-row">')]
    assert "metric" not in filters, "the metric control scopes one chart, not the filter row"


def test_chart_svgs_do_not_hide_their_focusable_marks(page: ParsedPage) -> None:
    """The subtree of ``role="img"`` is presentational, which would drop the per-mark
    buttons and their labels while leaving them in the tab order."""
    assert 'role: "img"' not in page.script
    assert page.script.count('role: "group"') == 3
    assert page.script.count('role: "button"') == 3


def test_small_multiples_follow_the_stacking_breakpoint(page: ParsedPage) -> None:
    """An SVG's coordinate system must equal its painted width, or the stacked layout
    magnifies every mark."""
    assert 'var SM_STACK_QUERY = "(max-width: 900px)";' in page.script
    assert "smStacked() ? wide" in page.script


def test_hovered_column_lifts_in_both_themes(page: ParsedPage) -> None:
    """fill-opacity blends toward the surface, which darkens the mark in dark mode."""
    assert "fill-opacity:0.78" not in page.script
    assert "filter:brightness" in page.script
    assert page.script.count("liftMark(bar);") == 2 and page.script.count("dropMark(bar);") == 2


def test_empty_figure_disables_its_table_toggle(page: ParsedPage) -> None:
    """An empty figure has no table twin, so its toggle would flip a label over
    nothing; the control stays present but inert."""
    assert "btn.disabled = true;" in page.script
    assert 'btn.setAttribute("aria-disabled", "true");' in page.script
    assert ".table-toggle:disabled" in page.style
    assert ".table-toggle:hover:not(:disabled)" in page.style


def test_figcaption_is_the_figures_own_child(page: ParsedPage) -> None:
    """HTML requires ``figcaption`` to be the first or last child of its ``figure``;
    nested in a layout div it names nothing."""
    assert "fig-head" not in page.text
    assert "fig.appendChild(cap);" in page.script
    assert "figcaption { grid-area: 1 / 1;" in page.style


def test_chart_grid_tracks_cannot_exceed_their_share(page: ParsedPage) -> None:
    """A bare ``1fr`` takes an automatic minimum from the widest table twin and pushes
    chart B off-screen instead of scrolling the table in its own container."""
    assert ".chart-row { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; }" in page.style
    assert ".chart-row { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); }" in page.style
    assert "grid-template-columns: 1fr 1fr" not in page.style


def test_success_text_uses_the_contrast_safe_step(page: ParsedPage) -> None:
    """``--good`` (#0ca30c) is 3.27:1 on the light surface: fine for a mark, below the
    floor for normal-size text, which uses the palette's success-text step."""
    assert "--good-text: #006300" in page.style
    assert page.style.count("--good-text: #0ca30c") == 2
    assert ".verdict.pass { color: var(--good-text); }" in page.style
    assert "value.good" not in page.text
    assert '#status-pill[data-status="running"]' not in page.style


def test_new_row_flash_is_chrome_not_an_identity_hue(page: ParsedPage) -> None:
    """A fresh Osprey row may not arrive wearing Sparrow's series colour."""
    assert "tr.row-new { background: color-mix(in srgb, var(--ink) 6%, transparent); }" in page.style
    assert "var(--s1) 14%" not in page.style


def test_swallowed_failures_are_diagnosable(page: ParsedPage) -> None:
    """The poll loop keeps its graceful fallback, but a failure must still reach the
    console and the header title."""
    assert "function logError(" in page.script
    assert page.script.count("logError(") >= 4
    assert "void err;" not in page.script
    assert 'stamp.title = "render failed: "' in page.script


def test_header_keeps_the_clock_in_every_state(page: ParsedPage) -> None:
    """§8.2 row 1: ``#last-refresh`` is ``HH:MM:SS`` plus the state, never the state
    alone - the stamp is the only evidence on the page that polling is alive."""
    assert "Poller.lastStamp = stamp;" in page.script
    assert "lastStamp: null," in page.script
    assert 'MIDDOT + " \u2026 waiting for sweep to start"' in page.script
    assert "prefix + \"reconnecting" in page.script


def test_feed_highlights_new_rows(page: ParsedPage) -> None:
    assert "row-new" in page.script and "tr.row-new" in page.style
    assert "maxTrialId" in page.script
    assert "transition: background 1.5s ease" in page.style


def test_responsive_breakpoints(page: ParsedPage) -> None:
    assert "@media (max-width: 900px)" in page.style
    assert "@media (min-width: 1200px)" in page.style
    assert "grid-template-columns: repeat(6, minmax(0, 1fr))" in page.style
    assert "overflow-x: auto" in page.style
    assert "padding: 0 16px 28px" in page.style


def test_hidden_flag_wins_over_the_id_display_rules(page: ParsedPage) -> None:
    assert "[hidden] { display: none !important; }" in page.style


# --------------------------------------------------------------------------- polling behaviour


def test_polls_the_state_endpoint_without_embedded_configuration(page: ParsedPage) -> None:
    assert '"/api/state"' in page.script
    assert 'cache: "no-store"' in page.script
    assert "server.refresh_seconds" in page.script or "refresh_seconds" in page.script
    assert "window.__PQBENCH" not in page.text, "the page must learn everything from /api/state"


def test_backoff_and_reconnecting_state(page: ParsedPage) -> None:
    assert "Math.min(30000, 2000 * Math.pow(2," in page.script
    assert "reconnecting" in page.script
    assert '"retrying"' in page.script


def test_polling_pauses_while_hidden(page: ParsedPage) -> None:
    assert "document.hidden" in page.script
    assert '"visibilitychange"' in page.script


def test_state_schema_keys_are_all_consumed(page: ParsedPage) -> None:
    for key in STATE_KEYS:
        assert key in page.script, f"top-level state key {key!r} unused"
    for key in ("planned_total", "measured_done", "warmup_done", "rate_per_min", "eta_seconds",
                "elapsed_seconds", "current_block", "packet_hist", "bytes_total_p50", "wire_bytes_p50",
                "capture_ok_pct", "netem_drops", "db_state", "requested_run_id"):
        assert key in page.script, f"state field {key!r} unused"


# --------------------------------------------------------------------------- the ?demo=1 self-test


def test_self_test_renders_without_fetching(page: ParsedPage) -> None:
    assert 'PARAMS.get("demo") === "1"' in page.script
    assert "function demoState()" in page.script
    selftest = page.script[page.script.index("if (SELFTEST)") :]
    assert "render(demoState())" in selftest
    assert "Poller.tick();" in selftest


def test_self_test_state_carries_every_schema_key(page: ParsedPage) -> None:
    """The built-in sample state must be shaped like §4.3, not a reduced stand-in."""
    demo = page.script[page.script.index("function demoState()") : page.script.index("function round3")]
    for key in ("codenames", "codepoint_hex", "in_grid", "planned_total", "current_block",
                "packet_hist", "bytes_total_p50", "n_captured", "handshake_ms", "verdict",
                "trials_done", "error_kind", "error_message", "generated_at", "refresh_seconds",
                "db_path", "db_state", "requested_run_id"):
        assert key in demo, f"sample state misses {key!r}"
    assert "classical" in demo and "hybrid" in demo and "pq_only" in demo


# --------------------------------------------------------------------------- script sanity


def test_script_brackets_balance(page: ParsedPage) -> None:
    problems = JsBalanceCheck(page.script).problems()
    assert not problems, "\n".join(problems)


def test_script_declares_no_globals_beyond_the_iife(page: ParsedPage) -> None:
    body = page.script.strip()
    assert body.startswith("(function ()")
    assert body.endswith("})();")


# --------------------------------------------------------------------------- cross-check with the module


def test_codename_colours_match_the_page_tokens(page: ParsedPage) -> None:
    codenames = pytest.importorskip("pqbench.codenames")
    seen: list[str] = []
    for config in codenames.ordered_configs():
        codename = codenames.codename_for(config)
        seen.extend((codename.color_light, codename.color_dark))
        assert codename.color_light in page.style
        assert codename.color_dark in page.style
    assert sorted(seen) == sorted(SERIES_HEXES)


def test_codename_labels_are_not_hardcoded_in_the_markup(page: ParsedPage) -> None:
    """Labels arrive with the JSON; only the ``?demo=1`` sample state may name them."""
    codenames = pytest.importorskip("pqbench.codenames")
    markup = page.text[: page.text.index("<script>")]
    for config in codenames.ordered_configs():
        label = codenames.codename_for(config).label
        assert label not in markup, f"{label!r} is baked into the markup"


def _selector_hints() -> Sequence[str]:
    """Kept for readability of :data:`TABULAR_SELECTOR_HINTS` in failures."""
    return TABULAR_SELECTOR_HINTS
