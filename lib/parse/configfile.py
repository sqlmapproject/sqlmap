#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import io
import re

from lib.core.common import checkFile
from lib.core.common import extractRegexResult
from lib.core.common import getSafeExString
from lib.core.common import openFile
from lib.core.common import unArrayizeValue
from lib.core.common import UnicodeRawConfigParser
from lib.core.convert import getUnicode
from lib.core.data import cmdLineOptions
from lib.core.data import conf
from lib.core.data import logger
from lib.core.defaults import defaults
from lib.core.enums import OPTION_TYPE
from lib.core.exception import SqlmapMissingMandatoryOptionException
from lib.core.exception import SqlmapSyntaxException
from lib.core.optiondict import optDict
from lib.core.settings import CONFIG_LINE_MARKER
from lib.core.settings import PARAMETER_SEMICOLON_MARKER
from lib.core.settings import QUOTED_CONFIG_VALUE_REGEX

config = None

def readConfig(stream):
    """
    Returns parsed content of a configuration file
    """

    retVal = UnicodeRawConfigParser()

    if hasattr(retVal, "read_file"):
        retVal.read_file(stream)
    else:
        # Note: Python 2 treats everything after ' ;' as an inline comment (e.g. cookie 'a=1 ;b=2')
        retVal.readfp(io.StringIO(re.sub(r"(?<=[ \t]);", PARAMETER_SEMICOLON_MARKER, stream.read())))

    return retVal

def getConfigValue(config, section, option):
    """
    Returns (string) value as it was prior to the saving (i.e. reverse of the changes made in saveConfig())
    """

    retVal = (config.get(section, option) or "").replace(PARAMETER_SEMICOLON_MARKER, ';')
    # Note: each single marker was inserted by saveConfig(), while literal ones were doubled there
    retVal = re.sub(r"(?:%s)+" % re.escape(CONFIG_LINE_MARKER), lambda match: CONFIG_LINE_MARKER * (len(match.group(0)) // len(CONFIG_LINE_MARKER) // 2), retVal)
    return extractRegexResult(QUOTED_CONFIG_VALUE_REGEX, retVal) or retVal

def configFileProxy(section, option, datatype):
    """
    Parse configuration file and save settings into the configuration
    advanced dictionary.
    """

    if not config.has_option(section, option):  # Note: option could have been moved to another section since the (older) file was made (e.g. 'authRefresh')
        section = next((_ for _ in config.sections() if config.has_option(_, option)), section)

    if config.has_option(section, option):
        try:
            if datatype == OPTION_TYPE.BOOLEAN:
                value = config.getboolean(section, option) if config.get(section, option) else False
            elif datatype == OPTION_TYPE.INTEGER:
                value = config.getint(section, option) if config.get(section, option) else 0
            elif datatype == OPTION_TYPE.FLOAT:
                value = config.getfloat(section, option) if config.get(section, option) else 0.0
            else:
                value = getConfigValue(config, section, option)
        except ValueError as ex:
            errMsg = "error occurred while processing the option "
            errMsg += "'%s' in provided configuration file ('%s')" % (option, getUnicode(ex))
            raise SqlmapSyntaxException(errMsg)

        if value or (option in defaults and config.get(section, option)):  # Note: explicit zero (e.g. 'retries = 0') must not be replaced with a (non-zero) default value
            conf[option] = value
        else:
            conf[option] = None
    else:
        debugMsg = "missing requested option '%s' (section " % option
        debugMsg += "'%s') in the configuration file, " % section
        debugMsg += "skipping"
        logger.debug(debugMsg)

def configFileParser(configFile):
    """
    Parse configuration file and save settings into the configuration
    advanced dictionary.
    """

    global config

    debugMsg = "parsing configuration file"
    logger.debug(debugMsg)

    checkFile(configFile)
    configFP = openFile(configFile, 'r')

    try:
        config = readConfig(configFP)
    except Exception as ex:
        errMsg = "you have provided an invalid and/or unreadable configuration file ('%s')" % getSafeExString(ex)
        raise SqlmapSyntaxException(errMsg)
    finally:
        configFP.close()

    if config.has_section("API"):                                          # Note: has to be known prior to reporting of any problem with the other options
        for option, datatype in optDict["API"].items():
            configFileProxy("API", option, datatype)

    known = set(option.lower() for family in optDict.values() for option in family)
    for section in config.sections():
        for option in config.options(section):
            if option.lower() not in known:
                logger.warning("ignoring unknown option '%s' (section '%s') in the configuration file" % (option, section))

    mandatory = False

    for option in ("direct", "url", "logFile", "bulkFile", "googleDork", "requestFile", "openApiFile", "wizard"):
        if config.has_option("Target", option) and config.get("Target", option) or cmdLineOptions.get(option):
            mandatory = True
            break

    if not mandatory:
        errMsg = "missing a mandatory option in the configuration file "
        errMsg += "(direct, url, logFile, bulkFile, googleDork, requestFile, openApiFile or wizard)"
        raise SqlmapMissingMandatoryOptionException(errMsg)

    for family, optionData in optDict.items():
        for option, datatype in optionData.items():
            datatype = unArrayizeValue(datatype)
            configFileProxy(family, option, datatype)
