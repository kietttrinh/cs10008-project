"""Windows setup subcommands (`ogk-service.exe setup <step>`).

All install, upgrade and uninstall logic lives here behind the `SetupHost` port
so it can be tested on any OS with `FakeSetupHost`. The Inno Setup wizard only
collects user choices, invokes these subcommands, and displays their output.

Owner: SV-Client · Task: T-060
"""
