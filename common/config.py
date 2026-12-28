"""Configuration loading helpers."""
import os

import yaml


def load_config(path):
    """Load a YAML config; relative paths inside it resolve against its directory."""
    path = os.path.abspath(path)
    with open(path, 'r') as f:
        cfg = yaml.safe_load(f) or {}
    cfg['_configDir'] = os.path.dirname(path)
    return cfg


def config_dir(cfg):
    return cfg.get('_configDir', os.getcwd())


def env_or(name, default=None):
    value = os.environ.get(name)
    return value if value not in (None, '') else default
