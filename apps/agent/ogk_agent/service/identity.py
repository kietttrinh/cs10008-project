"""The service's identity as Windows shows it: internal name, display name, description.

NT1 (transparency): the name in services.msc must say plainly what the service does,
so the two texts come from the shared message catalog (keys `service.display_name`
and `service.description`) like every other user-visible string.

They are resolved ONCE, when the service is installed, in the installer's language:
Windows stores them in the service configuration and does not ask the program again.
The installer (T-060) passes the language in the `OGK_INSTALL_LANG` environment
variable; without it, or with an unknown value, the default is Vietnamese.

This file is plain Python so it can be tested on any OS; the pywin32 class that uses
it is `platform/windows/service_framework.py`.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

import os
from collections.abc import Mapping

SERVICE_NAME = "OGKService"  # the internal name used by `sc` and the SCM; never translated
INSTALL_LANG_ENV = "OGK_INSTALL_LANG"


def service_texts(environ: Mapping[str, str] = os.environ) -> tuple[str, str]:
    """Return (display name, description) in the install language.

    Owner: SV-Client · Task: T-013
    """
    # Imported here, not at the top: in a frozen build missing Babel or the catalogs
    # even this import can fail, and safe_service_texts() must be able to catch it.
    from ogk_core.i18n import Translator

    # The Translator falls back to "vi" for any language it does not support.
    tr = Translator(locale=environ.get(INSTALL_LANG_ENV, "vi"))
    return tr.t("service.display_name"), tr.t("service.description")


# Used only when the catalog cannot be read (for example a frozen build packaged
# without the locale data). Plain English, still saying what the service does (NT1).
FALLBACK_DISPLAY_NAME = "OGK computer-time service"
FALLBACK_DESCRIPTION = "Applies the rules set by the parents."


def safe_service_texts(environ: Mapping[str, str] = os.environ) -> tuple[str, str]:
    """Like `service_texts`, but never raises: falls back to fixed English texts.

    The Windows service class reads its names at import time, BEFORE it can talk to
    the SCM. An exception there would kill the service with no useful status, so a
    missing or broken catalog must not be able to stop the service from starting.

    Owner: SV-Client · Task: T-013
    """
    try:
        return service_texts(environ)
    except Exception:  # any catalog/Babel problem; nothing is logged: no logger yet
        return FALLBACK_DISPLAY_NAME, FALLBACK_DESCRIPTION
