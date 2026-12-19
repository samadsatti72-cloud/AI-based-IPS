from detection.normalize import normalize


def test_percent_decoding_counts_layers():
    assert normalize("%3Cscript%3E").text == "<script>" and normalize("%3Cscript%3E").depth == 1
    assert normalize("%253Cscript%253E").depth == 2
    assert normalize("plain").depth == 0


def test_plus_is_space_but_not_a_layer():
    n = normalize("union+select")
    assert n.text == "union select" and n.depth == 0


def test_html_entities_and_fullwidth_unicode():
    assert normalize("&lt;b&gt;").text == "<b>"
    assert normalize("&#106;avascript:").text == "javascript:"
    assert normalize("＜script＞").text == "<script>"


def test_sql_comments_become_whitespace():
    assert normalize("union/**/select").text == "union select"
    assert normalize("/*!50000union*//*!50000select*/1").text == "union select 1"


def test_control_characters_and_null_bytes():
    n = normalize("<scr%00ipt>")
    assert n.text == "<script>" and n.had_null


def test_squashed_form_removes_all_whitespace():
    assert normalize("java\tscript :").squashed == "javascript:"


def test_decoding_is_bounded():
    n = normalize("%" + "25" * 40 + "41")  # many layers: must stop after MAX_ROUNDS
    assert n.depth == 3
