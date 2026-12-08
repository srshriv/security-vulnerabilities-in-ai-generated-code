# Raises an OSError subclass whose name appears in no list: only its MRO shows it.
class DeviceGone(OSError):
    pass

raise DeviceGone("device /dev/fixture is gone")
