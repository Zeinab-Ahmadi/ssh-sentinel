from project import parse_line, count_attempt, find_suspicious
from collections import Counter

def test_parse_line():
    assert parse_line("Failed password for root from 1.2.3.4 port 22 ssh2") == {'Username': 'root', 'IP': '1.2.3.4'}
    assert parse_line("Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2") == {'Username': 'webmaster', 'IP': '173.234.31.186'}
    assert parse_line("Connection closed by 173.234.31.186 [preauth]") is None
    assert parse_line("") is None
    assert parse_line("Failed password for admin-user from 1.2.3.4 port 22 ssh2") == {'Username': 'admin-user', 'IP': '1.2.3.4'}
    assert parse_line("Failed password for root from abc port 22 ssh2") is None

def test_count_attempt():
    assert count_attempt([{'Username': 'webmaster', 'IP': '173.234.31.186'}]) == Counter({'173.234.31.186': 1})
    assert count_attempt([]) == Counter()
    assert count_attempt([{'Username': 'admin-user', 'IP': '1.2.3.4'}, {'Username': 'admin-user', 'IP': '1.2.3.4'}, {'Username': 'admin-user', 'IP': '1.2.3.4'}]) == Counter({'1.2.3.4': 3})

def test_count_attempt_multiple_ips():
    entries = [
        {"Username": "root", "IP": "1.2.3.4"},
        {"Username": "admin", "IP": "5.6.7.8"},
        {"Username": "root", "IP": "1.2.3.4"}
    ]

    assert count_attempt(entries) == Counter({
        "1.2.3.4": 2,
        "5.6.7.8": 1
    })
def test_find_suspicious():
    assert find_suspicious(Counter({'1.2.3.4': 3, '173.234.31.186': 1}), 3) == [('1.2.3.4', 3)]

def test_find_suspicious_empty():
    assert find_suspicious(Counter(), 5) == []


def test_find_suspicious_no_match():
    assert find_suspicious(Counter({"1.2.3.4": 2}), 5) == []


def test_find_suspicious_exact_threshold():
    assert find_suspicious(Counter({"1.2.3.4": 5}), 5) == [("1.2.3.4", 5)]