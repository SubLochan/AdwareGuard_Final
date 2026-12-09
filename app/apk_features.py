"""Static feature extraction from an APK into the 215 Drebin-215 features, using androguard.

Drebin-215 (Yerima & Sezer) defines 215 binary features in four groups. This module re-implements the extraction:
  * permissions:  manifest <uses-permission> entries, matched by their last name component (e.g. SEND_SMS)
  * intents:      actions declared in the manifest's intent filters
  * API calls:    classes and methods referenced in the DEX code, and selected string constants
  * commands:     shell-command strings (mount, chmod, /system/bin, ...) in the DEX string pool
The original authors' extraction tooling is not public in exactly this form, so values can differ slightly from
the dataset for the same APK. The UI states this.
"""
import re

from androguard.core.apk import APK
from androguard.core.dex import DEX

try:                                   # androguard logs very verbosely through loguru
    from loguru import logger
    logger.remove()
except Exception:                       # pragma: no cover
    pass


def _api_rule(name):
    """Return a predicate over (classes, methods, class_methods, strings) for one API-call feature name."""
    if name.startswith("android.intent.action."):
        return lambda c, m, cm, s: name in s
    if name.startswith("L") and "." in name and name[1].islower():           # Ljava.lang.Class.getMethods
        parts = name[1:].split(".")
        cls, meth = "L" + "/".join(parts[:-1]) + ";", parts[-1]
        return lambda c, m, cm, s: (cls, meth) in cm
    if re.fullmatch(r"[a-z]+(\.[a-z0-9]+)+\.[A-Z]\w*", name):                # android.telephony.SmsManager
        cls = "L" + name.replace(".", "/") + ";"
        return lambda c, m, cm, s: cls in c
    if re.fullmatch(r"[A-Z]\w*\.\w+", name):                                 # TelephonyManager.getLine1Number
        simple, meth = name.split(".")
        meth = "<init>" if meth == "init" else meth
        return lambda c, m, cm, s: any(k.endswith("/" + simple + ";") and v == meth for k, v in cm)
    if name[0].isupper():                                                     # DexClassLoader, ServiceConnection
        if name.isupper():                                                    # SET_ALARM, ACCOUNT_MANAGER
            return lambda c, m, cm, s: any(name in x for x in s)
        return lambda c, m, cm, s: any(k.endswith("/" + name + ";") for k in c)
    return lambda c, m, cm, s: name in m                                      # transact, bindService


def _command_rule(name):
    if name.startswith("/"):
        return lambda strings: any(name in x for x in strings)
    pat = re.compile(r"(^|[\s/;'\"])" + re.escape(name) + r"($|[\s;'\"])")
    return lambda strings: any(pat.search(x) for x in strings)


class DrebinExtractor:
    def __init__(self, feature_names, feature_groups):
        self.names, self.groups = feature_names, feature_groups
        self.api_rules = {n: _api_rule(n) for n, g in zip(feature_names, feature_groups) if g == "api"}
        self.cmd_rules = {n: _command_rule(n) for n, g in zip(feature_names, feature_groups) if g == "command"}

    def extract(self, apk_path):
        a = APK(apk_path)
        perms = {p.split(".")[-1] for p in (a.get_permissions() or [])}
        actions = set()
        for kind, items in (("activity", a.get_activities()), ("service", a.get_services()), ("receiver", a.get_receivers())):
            for comp in items or []:
                filters = a.get_intent_filters(kind, comp) or {}
                actions.update(filters.get("action", []))
        classes, methods, class_methods, strings = set(), set(), set(), set()
        for raw in a.get_all_dex():
            d = DEX(raw)
            for mid in d.get_methods_id_item().gets():
                cn, mn = mid.get_class_name(), mid.get_name()
                classes.add(cn); methods.add(mn); class_methods.add((cn, mn))
            strings.update(d.get_strings())
        x, evidence = [], {}
        for n, g in zip(self.names, self.groups):
            if g == "permission":
                v = n in perms
            elif g == "intent":
                v = n in actions or any(act.endswith("." + n) or act == n for act in actions)
            elif g == "api":
                v = self.api_rules[n](classes, methods, class_methods, strings)
            else:
                v = self.cmd_rules[n](strings)
            x.append(1.0 if v else 0.0)
            if v:
                evidence[n] = g
        meta = dict(package=a.get_package(), app_name=_safe(a.get_app_name), version=_safe(a.get_androidversion_name),
                    min_sdk=_safe(a.get_min_sdk_version), target_sdk=_safe(a.get_target_sdk_version),
                    permissions_declared=len(a.get_permissions() or []), dex_files=len(list(a.get_all_dex())),
                    features_matched=len(evidence))
        return x, evidence, meta


def _safe(fn):
    try:
        return fn()
    except Exception:
        return None
