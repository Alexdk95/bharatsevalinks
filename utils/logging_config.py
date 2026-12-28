"""Simple logging configuration helper."""
import logging

def configure_logging(level=None):
    logging.basicConfig(level=level or logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    return logging.getLogger("bharatsevalink")
