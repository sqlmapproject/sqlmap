#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Offline tests for the ORM filter leak engine ('--orm'), against small models of the filters of Django (vulnserver), Prisma,
Sequelize, Strapi and Ransack. All but the first one act as those do on top of the SQLite: search is case-insensitive, while comparison is not
"""

import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

import lib.techniques.orm.inject as orm

from extra.vulnserver import vulnserver
from lib.core.data import conf
from lib.core.data import kb
from lib.core.enums import PLACE
from lib.core.enums import POST_HINT
from lib.core.settings import ORM_ERROR_REGEX
from thirdparty.six.moves import urllib as _urllib

SECRET = "$2b$10$Ab_cD9/x%Z"

AUTHORS = (
    {"id": 1, "username": "luther", "password": SECRET, "is_admin": True},
    {"id": 2, "username": "fluffy", "password": "hunter2", "is_admin": False},
)
ARTICLES = (
    {"id": 1, "title": "luther blisset", "author": AUTHORS[0]},
    {"id": 2, "title": "fluffy bunny", "author": AUTHORS[1]},
)


def _like(text, value):
    return re.search("^%s" % "".join({"%": ".*", "_": "."}.get(_, re.escape(_)) for _ in value), text, re.I | re.S) is not None


def _compare(operator, current, value):
    if operator in ("equals", "eq", "not", "not_eq"):
        return (current == value) != operator.startswith("not")
    elif operator in ("gt", "gte", "gteq", "lt", "lte", "lteq"):
        return {"gt": current > value, "lt": current < value}.get(operator[:2] if len(operator) == 2 else None, current >= value if operator[0] == 'g' else current <= value)
    elif operator in ("contains", "cont"):
        return _like(current, "%%%s" % value)
    elif operator in ("startsWith", "start"):
        return _like(current, value)
    elif operator == "like":
        return _like(current + "\0", "%s\0" % value)
    elif operator == "start_any":
        return any(_like(current, _) for _ in value)
    elif operator in ("notIn", "not_in"):
        return current not in value
    raise ValueError("PrismaClientValidationError: Unknown argument `%s`" % operator)


def _prisma(record, where):
    for name, value in where.items():
        if name == "OR":
            if not any([_prisma(record, _) for _ in value]):
                return False
        elif name not in record:
            raise ValueError("PrismaClientValidationError: Unknown argument `%s`" % name)
        elif isinstance(record[name], dict):
            if not _prisma(record[name], value):
                return False
        else:
            for operator, operand in (value if isinstance(value, dict) else {"equals": value}).items():
                if any(type(_) != type(record[name]) and not hasattr(record[name], "lower") for _ in [operand]):
                    raise ValueError("PrismaClientValidationError: Invalid value")
                if not _compare(operator, record[name], operand):
                    return False
    return True


def _ransack(record, names):
    for name, value in names.items():
        match = re.search(r"\A(author_)?(id|title|username|password|is_admin)_(not_eq|eq|cont|start_any|start|gteq|gt|lteq|lt|not_in)\Z", name)
        current = (record["author"] if match.group(1) else record).get(match.group(2)) if match else None
        if current is None:                                                # Note: unknown conditions are ignored
            continue
        if not hasattr(current, "lower"):
            if match.group(3) in ("start", "start_any", "cont", "not_in"):
                return False
            try:
                value = type(current)(int(value))
            except ValueError:
                return False
        if not _compare(match.group(3), current, value):
            return False
    return True


class TestORM(unittest.TestCase):
    CONF = ("parameters", "paramDict", "data", "string", "notString", "regexp", "paramDel", "col", "tbl", "testParameter", "skip", "paramExclude", "beep", "verbose")

    def setUp(self):
        self._conf = dict((_, conf.get(_)) for _ in self.CONF)
        self._saved = orm.Request.__dict__["getPage"], orm.reportRecords, orm.reportFinding, kb.get("postHint")
        self.records, self.findings = {}, []
        for _ in self.CONF:
            conf[_] = None
        conf.verbose = 0
        orm.reportRecords = lambda header, title, columns, rows, note=None: self.records.update({title: [dict(zip(columns, row)) for row in rows]})
        orm.reportFinding = lambda *args, **kwargs: self.findings.append(args)

    def tearDown(self):
        conf.update(self._conf)
        orm.Request.getPage, orm.reportRecords, orm.reportFinding, kb.postHint = self._saved

    def _scan(self, application, get=None, data=None, parameter=None):
        def getPage(get=None, post=None, **kwargs):
            try:
                rows = application(json.loads(post) if post else dict(_urllib.parse.parse_qsl(get, keep_blank_values=True)), get or "")
                return "<html><menu>%s</menu>%s</html>" % ("static " * 200, "".join("<li>%s</li>" % _["title"] for _ in rows)), {}, 200
            except ValueError as ex:
                return str(ex), {}, 500

        orm.Request.getPage = staticmethod(getPage)
        place = PLACE.CUSTOM_POST if data else PLACE.GET
        conf.parameters, conf.data = {place: data or get}, data
        conf.paramDict = {place: {parameter: ""}}
        kb.postHint = POST_HINT.JSON if data else None
        orm.ormScan()

    def _check(self, title="author", key="id"):
        self.assertEqual(len(self.findings), 1)
        rows = self.records[title]
        self.assertEqual([(_[key], _["username"], _["password"]) for _ in rows], [(_["id"], _["username"], _["password"]) for _ in AUTHORS])
        return rows

    def test_django(self):
        expected = [(1, "luther", "pbkdf2_sha256$S3cR3t="), (2, "fluffy", "hunter2")]
        for swallow in (False, True):
            def application(params, _):
                try:
                    return vulnserver.orm_filter(params)
                except ValueError:
                    if swallow:
                        return vulnserver.ORM_ARTICLES                     # Note: as if there was no filter at all
                    raise
            self.records, self.findings = {}, []
            self._scan(application, "title=luther", parameter="title")
            self.assertEqual([(_["pk"], _["username"], _["password"]) for _ in self.records["author"]], expected, swallow)
            self.assertEqual([_["is_superuser"] for _ in self.records["author"]], ["true", "false"])

    def test_prisma(self):
        self._scan(lambda body, _: [_ for _ in ARTICLES if _prisma(_, body["where"])], data='{"where": {"title": "luther blisset"}, "take": 5}', parameter="JSON title")
        self.assertEqual([_["is_admin"] for _ in self._check()], ["true", "false"])

    def test_aliases(self):
        def _record(record, relation):                                     # Note: Sequelize has relations as '$author.password$'
            return dict([(k, v) for k, v in record.items() if k != "author"] + [("$author.%s$" % k, v) for k, v in record["author"].items()]) if relation else record

        def _where(where, relation):
            retVal = {}
            for name, value in where.items():
                if name == "$or":
                    retVal["OR"] = [_where(_, relation) for _ in value]
                    continue
                if isinstance(value, dict):
                    value = dict((NAMES[relation].get(k, k), v) for k, v in _where(value, relation).items())
                retVal[name] = value
            return retVal

        NAMES = {True: {"$eq": "equals", "$ne": "not", "$notIn": "notIn", "$like": "like"}, False: {"$eq": "equals", "$ne": "not", "$notIn": "notIn", "$contains": "contains", "$startsWith": "startsWith"}}
        for _ in NAMES.values():
            _.update((("$gt", "gt"), ("$gte", "gte"), ("$lt", "lt"), ("$lte", "lte")))

        for relation, backend in ((True, "Sequelize"), (False, "Strapi")):
            self.records, self.findings = {}, []
            self._scan(lambda body, _: [_ for _ in ARTICLES if _prisma(_record(_, relation), _where(body["where"], relation))], data='{"where": {"title": "luther blisset"}}', parameter="JSON title")
            self._check()
            self.assertIn(backend, repr(self.findings[0]))

    def test_ransack(self):
        def application(_, query):
            names = {}
            for name, value in _urllib.parse.parse_qsl(query):
                match = re.search(r"\Aq\[(\w+)\](\[\])?\Z", name)
                if match and match.group(2):
                    names.setdefault(match.group(1), []).append(value)
                elif match:
                    names[match.group(1)] = value
            return [_ for _ in ARTICLES if _ransack(_, names)]
        self._scan(application, "q[title_cont]=luther&page=1", parameter="q[title_cont]")
        self._check()

    def test_safe(self):
        def declared(params, _):
            return [_ for _ in ARTICLES if params.get("title__contains", params.get("title", "")) in _["title"]]

        def anywhere(params, _):                                           # Note: any of the parameters is searched for
            return [_ for _ in ARTICLES if any(value and value in _["title"] for value in params.values())]

        def echo(params, query):
            return [{"title": "%s %s" % (query, params)}]

        for application in (declared, anywhere, echo, lambda params, _: ARTICLES, lambda params, _: ()):
            self._scan(application, "title=luther", parameter="title")
            self.assertEqual((self.findings, self.records), ([], {}))

    def test_names(self):
        conf.tbl, conf.col = "author", "password"
        self._scan(lambda params, _: vulnserver.orm_filter(params), "title=luther", parameter="title")
        self.assertEqual(list(self.records), ["author"])
        self.assertEqual(set(self.records["author"][0]), set(("pk", "password")))

    def test_slot(self):
        def _slot(dialect, value, parameter):
            conf.parameters, conf.data = {PLACE.GET: value}, value
            slot = orm._slot(dialect, PLACE.CUSTOM_POST if value.startswith("{") else PLACE.GET, parameter)
            return slot and (slot.container, slot.field, slot.value)

        self.assertEqual(_slot(orm.Django, "title__icontains=x", "title__icontains"), ((), "title", "x"))
        self.assertEqual(_slot(orm.Prisma, "filter[title][contains]=x", "filter[title][contains]"), (("filter",), "title", "x"))
        self.assertEqual(_slot(orm.Ransack, "q[title_cont]=x", "q[title_cont]"), (("q",), "title", "x"))
        self.assertEqual(_slot(orm.Prisma, '{"where": {"title": {"contains": "x"}}}', "JSON contains"), (("where",), "title", "x"))
        self.assertEqual(_slot(orm.Prisma, "where=%7B%22title%22%3A%22x%22%7D", "where"), ((), "title", "x"))
        self.assertIsNone(_slot(orm.Prisma, "{x", "JSON x"))

    def test_errors(self):
        for text in ("Cannot resolve keyword 'x' into field. Choices are: id", "Invalid `prisma.user.findMany()` invocation:", "Invalid search term x_start"):
            self.assertTrue(re.search(ORM_ERROR_REGEX, text), text)


if __name__ == "__main__":
    unittest.main()
