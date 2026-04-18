include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-gfsingbox-openwrt
PKG_VERSION:=0.2.16
PKG_RELEASE:=1
PKG_MAINTAINER:=OpenAI
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE

include $(TOPDIR)/feeds/luci/luci.mk

LUCI_TITLE:=GFSingBox for OpenWrt
LUCI_DESCRIPTION:=A GUI.for.SingBox inspired LuCI frontend for sing-box on OpenWrt with config mode switching
LUCI_DEPENDS:=+luci-base +luci-lib-jsonc +coreutils +curl +ca-bundle
LUCI_PKGARCH:=all

# Register package target
