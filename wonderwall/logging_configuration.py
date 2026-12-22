import logging
import os
import sys

from wonderwall.config import parse_log_file, parse_log_level


def setup_logger():
    # Some libraries manipulate the logger levels, this makes sure they are all reset
    # to a default state:
    loggers = [logging.getLogger(name) for name in logging.root.manager.loggerDict]
    for logger in loggers:
        logger.setLevel(logging.NOTSET)
        logger.propagate = True
        for handler in logger.handlers:
            logger.removeHandler(handler)

    log_file_location = parse_log_file(os.environ.get("LOG_FILE"))
    log_format = "%(asctime)-15s.%(msecs)03d [%(name)-24s][%(levelname)-8s] %(message)s"

    formatter = logging.Formatter(log_format, "%Y-%m-%dT%H:%M:%S")

    handlers: list[logging.Handler] = [logging.StreamHandler(stream=sys.stdout)]

    if log_file_location is not None:
        handlers.append(logging.FileHandler(log_file_location))

    root_logger = logging.getLogger()
    for handler in root_logger.handlers:
        logging.getLogger().removeHandler(handler)

    for handler in handlers:
        handler.setFormatter(formatter)
        root_logger.addHandler(handler)

    # An invalid LOG_LEVEL falls back to INFO so logging always comes up;
    # validate_config() reports the bad value.
    level = parse_log_level(os.environ.get("LOG_LEVEL"))
    root_logger.setLevel(logging.INFO if level is None else level)
    # Have the root logger announce if the logging level is None
    if level is None:
        root_logger.warning(
            "Invalid Logging Level '%r' provided, defaulting to INFO", level
        )
