#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import os
import re

from lib.core.common import openFile
from lib.core.common import posixToNtSlashes
from lib.core.common import randomStr
from lib.core.convert import getUnicode
from lib.core.data import conf
from lib.core.data import logger
from lib.core.enums import REGISTRY_OPERATION

class Registry(object):
    """
    This class defines methods to read and write Windows registry keys
    """

    def _quoteArgument(self, value):
        """
        Returns argument of REG command quoted for usage inside of a batch file

        >>> Registry()._quoteArgument("foo & %bar%\\\\") == '"foo & %%bar%%\\\\\\\\"'
        True
        >>> Registry()._quoteArgument('say "hi"') == '^"say \\\\^"hi\\\\^"^"'
        True
        """

        value = getUnicode(value or "")

        if re.search(r"\A\"[^\"]*\"\Z", value):  # Note: already quoted by user
            value = value[1:-1]

        retVal = "\"%s\"" % re.sub(r"(\\+)\Z", r"\1\1", re.sub(r"(\\*)\"", r'\1\1\"', value))

        if '"' in value:
            retVal = re.sub(r"([()<>&|^\"])", r"^\1", retVal)

        return retVal.replace("%", "%%")

    def _initVars(self, regKey, regValue, regType=None, regData=None, parse=False):
        self._regKey = regKey
        self._regValue = regValue
        self._regType = regType
        self._regData = regData

        _regKey, _regValue, _regData = (self._quoteArgument(_) for _ in (regKey, regValue, regData))

        self._randStr = randomStr(lowercase=True)
        self._batPathRemote = "%s/tmpr%s.bat" % (conf.tmpPath, self._randStr)
        self._batPathLocal = os.path.join(conf.outputPath, "tmpr%s.bat" % self._randStr)

        header = "@ECHO OFF\r\n"

        if re.search(r"[^\x00-\x7f]", _regKey + _regValue + _regData):
            header += "CHCP 65001 > NUL\r\n"  # Note: batch file is written as UTF-8

        readCmd = "REG QUERY %s /v %s" % (_regKey, _regValue)

        if parse:
            # Note: value is echoed with delayed expansion because its content (e.g. '&') would be otherwise interpreted as a part of the command
            readParse = "SETLOCAL DISABLEDELAYEDEXPANSION\r\nFOR /F \"tokens=*\" %%A IN ('" + readCmd + "') DO SET \"value=%%A\"\r\nSETLOCAL ENABLEDELAYEDEXPANSION\r\nECHO(!value!\r\n"
        else:
            readParse = readCmd

        self._batRead = (
            header,
            readParse,
        )

        self._batAdd = (
            header,
            "REG ADD %s /v %s /t %s /d %s /f" % (_regKey, _regValue, self._regType, _regData),
        )

        self._batDel = (
            header,
            "REG DELETE %s /v %s /f" % (_regKey, _regValue),
        )

    def _createLocalBatchFile(self):
        self._batPathFp = openFile(self._batPathLocal, "w")

        if self._operation == REGISTRY_OPERATION.READ:
            lines = self._batRead
        elif self._operation == REGISTRY_OPERATION.ADD:
            lines = self._batAdd
        elif self._operation == REGISTRY_OPERATION.DELETE:
            lines = self._batDel

        for line in lines:
            self._batPathFp.write(line)

        self._batPathFp.close()

    def _createRemoteBatchFile(self):
        logger.debug("creating batch file '%s'" % self._batPathRemote)

        self._createLocalBatchFile()
        self.writeFile(self._batPathLocal, self._batPathRemote, "text", forceCheck=True)

        os.unlink(self._batPathLocal)

    def readRegKey(self, regKey, regValue, parse=False):
        self._operation = REGISTRY_OPERATION.READ

        Registry._initVars(self, regKey, regValue, parse=parse)
        self._createRemoteBatchFile()

        logger.debug("reading registry key '%s' value '%s'" % (regKey, regValue))

        data = self.evalCmd("call \"%s\"" % posixToNtSlashes(self._batPathRemote))

        if data and not parse:
            pattern = '    '
            index = data.find(pattern)
            if index != -1:
                data = data[index + len(pattern):]

        self.delRemoteFile(self._batPathRemote)

        return data

    def addRegKey(self, regKey, regValue, regType, regData):
        self._operation = REGISTRY_OPERATION.ADD

        Registry._initVars(self, regKey, regValue, regType, regData)
        self._createRemoteBatchFile()

        debugMsg = "adding registry key value '%s' " % self._regValue
        debugMsg += "to registry key '%s'" % self._regKey
        logger.debug(debugMsg)

        self.execCmd(cmd="call \"%s\"" % posixToNtSlashes(self._batPathRemote))
        self.delRemoteFile(self._batPathRemote)

    def delRegKey(self, regKey, regValue):
        self._operation = REGISTRY_OPERATION.DELETE

        Registry._initVars(self, regKey, regValue)
        self._createRemoteBatchFile()

        debugMsg = "deleting registry key value '%s' " % self._regValue
        debugMsg += "from registry key '%s'" % self._regKey
        logger.debug(debugMsg)

        self.execCmd(cmd="call \"%s\"" % posixToNtSlashes(self._batPathRemote))
        self.delRemoteFile(self._batPathRemote)
