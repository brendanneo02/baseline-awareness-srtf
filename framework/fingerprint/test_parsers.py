"Tests for the fingerprint parsers using small synthetic inputs."

import json
import tempfile
import os

from . import zap_parser, nuclei_parser
from .classification import classify, SQLI, XSS, UNKNOWN


def test_classify_known_and_unknown():
    assert classify("SQL Injection") == SQLI
    assert classify("Reflected Cross Site Scripting") == XSS
    assert classify("Some Random Informational Alert") == UNKNOWN


def test_zap_parser_minimal():
    report = {
        "site": [
            {
                "alerts": [
                    {
                        "alert": "SQL Injection",
                        "riskcode": "3",
                        "instances": [
                            {"uri": "http://dvwa/sqli", "method": "GET",
                             "evidence": "SQL syntax"}
                        ],
                    }
                ]
            }
        ]
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(report, f)
        path = f.name
    try:
        fps = zap_parser.parse(path, "dvwa")
        assert len(fps) == 1
        assert fps[0].vulnerability_class == SQLI
        assert fps[0].severity == "high"
        assert fps[0].source_scanner == "zap"
    finally:
        os.unlink(path)


def test_nuclei_parser_minimal():
    line = json.dumps({
        "info": {"name": "Reflected XSS", "severity": "medium"},
        "matched-at": "http://dvwa/xss",
        "type": "http",
        "template-id": "reflected-xss",
    })
    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as f:
        f.write(line + "\n")
        path = f.name
    try:
        fps = nuclei_parser.parse(path, "dvwa")
        assert len(fps) == 1
        assert fps[0].vulnerability_class == XSS
        assert fps[0].severity == "medium"
        assert fps[0].source_scanner == "nuclei"
    finally:
        os.unlink(path)