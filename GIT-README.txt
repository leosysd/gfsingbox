Git-ready package.

Key fixes:
- Removed include $(INCLUDE_DIR)/package.mk
- Removed manual BuildPackage call
- Removed +sing-box dependency to avoid recursive dependency during SDK builds

On the router, install sing-box separately.
