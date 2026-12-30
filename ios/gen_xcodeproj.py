#!/usr/bin/env python3
"""Generate a clean, reproducible ios/Edgeway.xcodeproj for EdgewayApp + PacketTunnel."""

import hashlib
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
PROJ_DIR = os.path.join(ROOT, "Edgeway.xcodeproj")
SCHEME_DIR = os.path.join(PROJ_DIR, "xcshareddata", "xcschemes")


def oid(name: str) -> str:
    return hashlib.sha1(f"edgeway-ios:{name}".encode()).hexdigest()[:24].upper()


# Stable deterministic 24-hex Xcode object IDs
IDS = {k: oid(k) for k in [
    "project",
    "rootGroup",
    "appGroup",
    "tunnelGroup",
    "frameworksGroup",
    "productsGroup",
    "configXcconfig",
    "xcframeworkRef",
    "appProduct",
    "tunnelProduct",
    "appTarget",
    "tunnelTarget",
    "appSourcesPhase",
    "appResourcesPhase",
    "appFrameworksPhase",
    "appEmbedExtPhase",
    "tunnelSourcesPhase",
    "tunnelFrameworksPhase",
    "appProxy",
    "appDependency",
    "projConfigList",
    "projDebug",
    "projRelease",
    "appConfigList",
    "appDebug",
    "appRelease",
    "tunnelConfigList",
    "tunnelDebug",
    "tunnelRelease",
    "appXcframeworkBuild",
    "tunnelXcframeworkBuild",
    "embedTunnelBuild",
    "assetsRef",
    "assetsBuild",
    "appInfoPlist",
    "appEntitlements",
    "tunnelInfoPlist",
    "tunnelEntitlements",
    "netExtFrameworkRef",
    "appNetExtBuild",
    "tunnelNetExtBuild",
]}

APP_SWIFT_FILES = [
    ("EdgewayApp/EdgewayApp.swift", "EdgewayApp.swift"),
    ("EdgewayApp/ContentView.swift", "ContentView.swift"),
    ("EdgewayApp/VPNManager.swift", "VPNManager.swift"),
    ("EdgewayApp/WebView.swift", "WebView.swift"),
    ("EdgewayApp/SharedConfig.swift", "SharedConfig.swift"),
]

TUNNEL_SWIFT_FILES = [
    ("PacketTunnel/PacketTunnelProvider.swift", "PacketTunnelProvider.swift"),
]

for path, _ in APP_SWIFT_FILES + TUNNEL_SWIFT_FILES:
    IDS[f"ref:{path}"] = oid(f"ref:{path}")
for path, _ in APP_SWIFT_FILES:
    IDS[f"appBuild:{path}"] = oid(f"appBuild:{path}")
for path, _ in TUNNEL_SWIFT_FILES:
    IDS[f"tunnelBuild:{path}"] = oid(f"tunnelBuild:{path}")
# SharedConfig.swift is also compiled into PacketTunnel
IDS["tunnelBuild:EdgewayApp/SharedConfig.swift"] = oid("tunnelBuild:EdgewayApp/SharedConfig.swift")


def generate_pbxproj() -> str:
    build_files = []
    file_refs = []

    def add_bf(bid: str, ref_id: str, comment: str, settings: str = ""):
        extra = f" settings = {{ {settings} }};" if settings else ""
        build_files.append(f"\t\t{bid} /* {comment} */ = {{isa = PBXBuildFile; fileRef = {ref_id} /* {comment} */;{extra} }};")

    def add_fr(fid: str, name: str, path: str, ftype: str, source_tree: str = '"<group>"', explicit: bool = False):
        ft_key = "explicitFileType" if explicit else "lastKnownFileType"
        name_part = f' name = "{name}";' if name != path else ""
        file_refs.append(
            f'\t\t{fid} /* {name} */ = {{isa = PBXFileReference; {ft_key} = {ftype};{name_part} path = "{path}"; sourceTree = {source_tree}; }};'
        )

    # Source files
    for path, name in APP_SWIFT_FILES:
        add_fr(IDS[f"ref:{path}"], name, path, "sourcecode.swift")
        add_bf(IDS[f"appBuild:{path}"], IDS[f"ref:{path}"], name)
    for path, name in TUNNEL_SWIFT_FILES:
        add_fr(IDS[f"ref:{path}"], name, path, "sourcecode.swift")
        add_bf(IDS[f"tunnelBuild:{path}"], IDS[f"ref:{path}"], name)
    add_bf(IDS["tunnelBuild:EdgewayApp/SharedConfig.swift"], IDS["ref:EdgewayApp/SharedConfig.swift"], "SharedConfig.swift")

    # Config, plists, entitlements, assets
    add_fr(IDS["configXcconfig"], "Config.xcconfig", "Config.xcconfig", "text.xcconfig")
    add_fr(IDS["appInfoPlist"], "Info.plist", "EdgewayApp/Info.plist", "text.plist.xml")
    add_fr(IDS["appEntitlements"], "EdgewayApp.entitlements", "EdgewayApp/EdgewayApp.entitlements", "text.plist.entitlements")
    add_fr(IDS["tunnelInfoPlist"], "Info.plist", "PacketTunnel/Info.plist", "text.plist.xml")
    add_fr(IDS["tunnelEntitlements"], "PacketTunnel.entitlements", "PacketTunnel/PacketTunnel.entitlements", "text.plist.entitlements")
    add_fr(IDS["assetsRef"], "Assets.xcassets", "EdgewayApp/Assets.xcassets", "folder.assetcatalog")
    add_bf(IDS["assetsBuild"], IDS["assetsRef"], "Assets.xcassets")

    # Frameworks
    add_fr(IDS["xcframeworkRef"], "Edgeway.xcframework", "Frameworks/Edgeway.xcframework", "wrapper.xcframework")
    add_bf(IDS["appXcframeworkBuild"], IDS["xcframeworkRef"], "Edgeway.xcframework")
    add_bf(IDS["tunnelXcframeworkBuild"], IDS["xcframeworkRef"], "Edgeway.xcframework")

    add_fr(
        IDS["netExtFrameworkRef"],
        "NetworkExtension.framework",
        "System/Library/Frameworks/NetworkExtension.framework",
        "wrapper.framework",
        source_tree="SDKROOT",
    )
    add_bf(IDS["appNetExtBuild"], IDS["netExtFrameworkRef"], "NetworkExtension.framework")
    add_bf(IDS["tunnelNetExtBuild"], IDS["netExtFrameworkRef"], "NetworkExtension.framework")

    # Products
    add_fr(IDS["appProduct"], "Edgeway.app", "Edgeway.app", "wrapper.application", source_tree="BUILT_PRODUCTS_DIR", explicit=True)
    add_fr(IDS["tunnelProduct"], "PacketTunnel.appex", "PacketTunnel.appex", "wrapper.app-extension", source_tree="BUILT_PRODUCTS_DIR", explicit=True)
    add_bf(IDS["embedTunnelBuild"], IDS["tunnelProduct"], "PacketTunnel.appex", "ATTRIBUTES = (RemoveHeadersOnCopy, );")

    app_src_entries = "\n".join(
        f"\t\t\t\t{IDS[f'appBuild:{p}']} /* {n} */," for p, n in APP_SWIFT_FILES
    )
    tunnel_src_entries = "\n".join(
        [f"\t\t\t\t{IDS[f'tunnelBuild:{p}']} /* {n} */," for p, n in TUNNEL_SWIFT_FILES]
        + [f"\t\t\t\t{IDS['tunnelBuild:EdgewayApp/SharedConfig.swift']} /* SharedConfig.swift */,"]
    )
    app_group_children = "\n".join(
        [f"\t\t\t\t{IDS[f'ref:{p}']} /* {n} */," for p, n in APP_SWIFT_FILES]
        + [
            f"\t\t\t\t{IDS['assetsRef']} /* Assets.xcassets */,",
            f"\t\t\t\t{IDS['appInfoPlist']} /* Info.plist */,",
            f"\t\t\t\t{IDS['appEntitlements']} /* EdgewayApp.entitlements */,",
        ]
    )
    tunnel_group_children = "\n".join(
        [f"\t\t\t\t{IDS[f'ref:{p}']} /* {n} */," for p, n in TUNNEL_SWIFT_FILES]
        + [
            f"\t\t\t\t{IDS['tunnelInfoPlist']} /* Info.plist */,",
            f"\t\t\t\t{IDS['tunnelEntitlements']} /* PacketTunnel.entitlements */,",
        ]
    )

    def proj_settings(debug: bool) -> str:
        opt = "-Onone" if debug else "-O"
        comp = "incremental" if debug else "wholemodule"
        dbg_info = "dwarf" if debug else '"dwarf-with-dsym"'
        extra = 'GCC_OPTIMIZATION_LEVEL = 0;\n\t\t\t\tSWIFT_ACTIVE_COMPILATION_CONDITIONS = DEBUG;' if debug else 'ENABLE_NS_ASSERTIONS = NO;\n\t\t\t\tVALIDATE_PRODUCT = YES;'
        return f"""\t\t\t\tALWAYS_SEARCH_USER_PATHS = NO;
\t\t\t\tCLANG_ENABLE_MODULES = YES;
\t\t\t\tCLANG_ENABLE_OBJC_ARC = YES;
\t\t\t\tCODE_SIGN_STYLE = Automatic;
\t\t\t\tDEBUG_INFORMATION_FORMAT = {dbg_info};
\t\t\t\tENABLE_BITCODE = NO;
\t\t\t\t{extra}
\t\t\t\tIPHONEOS_DEPLOYMENT_TARGET = 15.0;
\t\t\t\tSDKROOT = iphoneos;
\t\t\t\tSWIFT_COMPILATION_MODE = {comp};
\t\t\t\tSWIFT_OPTIMIZATION_LEVEL = "{opt}";
\t\t\t\tSWIFT_VERSION = 5.0;
\t\t\t\tTARGETED_DEVICE_FAMILY = "1,2";"""

    return f"""// !$*UTF8*$!
{{
\tarchiveVersion = 1;
\tclasses = {{
\t}};
\tobjectVersion = 56;
\tobjects = {{

/* Begin PBXBuildFile section */
{chr(10).join(build_files)}
/* End PBXBuildFile section */

/* Begin PBXContainerItemProxy section */
\t\t{IDS['appProxy']} /* PBXContainerItemProxy */ = {{
\t\t\tisa = PBXContainerItemProxy;
\t\t\tcontainerPortal = {IDS['project']} /* Project object */;
\t\t\tproxyType = 1;
\t\t\tremoteGlobalIDString = {IDS['tunnelTarget']};
\t\t\tremoteInfo = PacketTunnel;
\t\t}};
/* End PBXContainerItemProxy section */

/* Begin PBXCopyFilesBuildPhase section */
\t\t{IDS['appEmbedExtPhase']} /* Embed Foundation Extensions */ = {{
\t\t\tisa = PBXCopyFilesBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tdstPath = "";
\t\t\tdstSubfolderSpec = 13;
\t\t\tfiles = (
\t\t\t\t{IDS['embedTunnelBuild']} /* PacketTunnel.appex in Embed Foundation Extensions */,
\t\t\t);
\t\t\tname = "Embed Foundation Extensions";
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t}};
/* End PBXCopyFilesBuildPhase section */

/* Begin PBXFileReference section */
{chr(10).join(file_refs)}
/* End PBXFileReference section */

/* Begin PBXFrameworksBuildPhase section */
\t\t{IDS['appFrameworksPhase']} /* Frameworks */ = {{
\t\t\tisa = PBXFrameworksBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tfiles = (
\t\t\t\t{IDS['appXcframeworkBuild']} /* Edgeway.xcframework in Frameworks */,
\t\t\t\t{IDS['appNetExtBuild']} /* NetworkExtension.framework in Frameworks */,
\t\t\t);
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t}};
\t\t{IDS['tunnelFrameworksPhase']} /* Frameworks */ = {{
\t\t\tisa = PBXFrameworksBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tfiles = (
\t\t\t\t{IDS['tunnelXcframeworkBuild']} /* Edgeway.xcframework in Frameworks */,
\t\t\t\t{IDS['tunnelNetExtBuild']} /* NetworkExtension.framework in Frameworks */,
\t\t\t);
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t}};
/* End PBXFrameworksBuildPhase section */

/* Begin PBXGroup section */
\t\t{IDS['rootGroup']} = {{
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
\t\t\t\t{IDS['configXcconfig']} /* Config.xcconfig */,
\t\t\t\t{IDS['appGroup']} /* EdgewayApp */,
\t\t\t\t{IDS['tunnelGroup']} /* PacketTunnel */,
\t\t\t\t{IDS['frameworksGroup']} /* Frameworks */,
\t\t\t\t{IDS['productsGroup']} /* Products */,
\t\t\t);
\t\t\tsourceTree = "<group>";
\t\t}};
\t\t{IDS['appGroup']} /* EdgewayApp */ = {{
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
{app_group_children}
\t\t\t);
\t\t\tname = EdgewayApp;
\t\t\tsourceTree = "<group>";
\t\t}};
\t\t{IDS['tunnelGroup']} /* PacketTunnel */ = {{
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
{tunnel_group_children}
\t\t\t);
\t\t\tname = PacketTunnel;
\t\t\tsourceTree = "<group>";
\t\t}};
\t\t{IDS['frameworksGroup']} /* Frameworks */ = {{
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
\t\t\t\t{IDS['xcframeworkRef']} /* Edgeway.xcframework */,
\t\t\t\t{IDS['netExtFrameworkRef']} /* NetworkExtension.framework */,
\t\t\t);
\t\t\tname = Frameworks;
\t\t\tsourceTree = "<group>";
\t\t}};
\t\t{IDS['productsGroup']} /* Products */ = {{
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
\t\t\t\t{IDS['appProduct']} /* Edgeway.app */,
\t\t\t\t{IDS['tunnelProduct']} /* PacketTunnel.appex */,
\t\t\t);
\t\t\tname = Products;
\t\t\tsourceTree = "<group>";
\t\t}};
/* End PBXGroup section */

/* Begin PBXNativeTarget section */
\t\t{IDS['appTarget']} /* Edgeway */ = {{
\t\t\tisa = PBXNativeTarget;
\t\t\tbuildConfigurationList = {IDS['appConfigList']} /* Build configuration list for PBXNativeTarget "Edgeway" */;
\t\t\tbuildPhases = (
\t\t\t\t{IDS['appSourcesPhase']} /* Sources */,
\t\t\t\t{IDS['appFrameworksPhase']} /* Frameworks */,
\t\t\t\t{IDS['appResourcesPhase']} /* Resources */,
\t\t\t\t{IDS['appEmbedExtPhase']} /* Embed Foundation Extensions */,
\t\t\t);
\t\t\tbuildRules = (
\t\t\t);
\t\t\tdependencies = (
\t\t\t\t{IDS['appDependency']} /* PBXTargetDependency */,
\t\t\t);
\t\t\tname = Edgeway;
\t\t\tproductName = Edgeway;
\t\t\tproductReference = {IDS['appProduct']} /* Edgeway.app */;
\t\t\tproductType = "com.apple.product-type.application";
\t\t}};
\t\t{IDS['tunnelTarget']} /* PacketTunnel */ = {{
\t\t\tisa = PBXNativeTarget;
\t\t\tbuildConfigurationList = {IDS['tunnelConfigList']} /* Build configuration list for PBXNativeTarget "PacketTunnel" */;
\t\t\tbuildPhases = (
\t\t\t\t{IDS['tunnelSourcesPhase']} /* Sources */,
\t\t\t\t{IDS['tunnelFrameworksPhase']} /* Frameworks */,
\t\t\t);
\t\t\tbuildRules = (
\t\t\t);
\t\t\tdependencies = (
\t\t\t);
\t\t\tname = PacketTunnel;
\t\t\tproductName = PacketTunnel;
\t\t\tproductReference = {IDS['tunnelProduct']} /* PacketTunnel.appex */;
\t\t\tproductType = "com.apple.product-type.app-extension";
\t\t}};
/* End PBXNativeTarget section */

/* Begin PBXProject section */
\t\t{IDS['project']} /* Project object */ = {{
\t\t\tisa = PBXProject;
\t\t\tattributes = {{
\t\t\t\tBuildIndependentTargetsInParallel = 1;
\t\t\t\tLastSwiftUpdateCheck = 1500;
\t\t\t\tLastUpgradeCheck = 1500;
\t\t\t}};
\t\t\tbuildConfigurationList = {IDS['projConfigList']} /* Build configuration list for PBXProject "Edgeway" */;
\t\t\tcompatibilityVersion = "Xcode 14.0";
\t\t\tdevelopmentRegion = en;
\t\t\thasScannedForEncodings = 0;
\t\t\tknownRegions = (
\t\t\t\ten,
\t\t\t\tBase,
\t\t\t);
\t\t\tmainGroup = {IDS['rootGroup']};
\t\t\tproductRefGroup = {IDS['productsGroup']} /* Products */;
\t\t\tprojectDirPath = "";
\t\t\tprojectRoot = "";
\t\t\ttargets = (
\t\t\t\t{IDS['appTarget']} /* Edgeway */,
\t\t\t\t{IDS['tunnelTarget']} /* PacketTunnel */,
\t\t\t);
\t\t}};
/* End PBXProject section */

/* Begin PBXResourcesBuildPhase section */
\t\t{IDS['appResourcesPhase']} /* Resources */ = {{
\t\t\tisa = PBXResourcesBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tfiles = (
\t\t\t\t{IDS['assetsBuild']} /* Assets.xcassets in Resources */,
\t\t\t);
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t}};
/* End PBXResourcesBuildPhase section */

/* Begin PBXSourcesBuildPhase section */
\t\t{IDS['appSourcesPhase']} /* Sources */ = {{
\t\t\tisa = PBXSourcesBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tfiles = (
{app_src_entries}
\t\t\t);
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t}};
\t\t{IDS['tunnelSourcesPhase']} /* Sources */ = {{
\t\t\tisa = PBXSourcesBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tfiles = (
{tunnel_src_entries}
\t\t\t);
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t}};
/* End PBXSourcesBuildPhase section */

/* Begin PBXTargetDependency section */
\t\t{IDS['appDependency']} /* PBXTargetDependency */ = {{
\t\t\tisa = PBXTargetDependency;
\t\t\ttarget = {IDS['tunnelTarget']} /* PacketTunnel */;
\t\t\ttargetProxy = {IDS['appProxy']} /* PBXContainerItemProxy */;
\t\t}};
/* End PBXTargetDependency section */

/* Begin XCBuildConfiguration section */
\t\t{IDS['projDebug']} /* Debug */ = {{
\t\t\tisa = XCBuildConfiguration;
\t\t\tbaseConfigurationReference = {IDS['configXcconfig']} /* Config.xcconfig */;
\t\t\tbuildSettings = {{
{proj_settings(True)}
\t\t\t}};
\t\t\tname = Debug;
\t\t}};
\t\t{IDS['projRelease']} /* Release */ = {{
\t\t\tisa = XCBuildConfiguration;
\t\t\tbaseConfigurationReference = {IDS['configXcconfig']} /* Config.xcconfig */;
\t\t\tbuildSettings = {{
{proj_settings(False)}
\t\t\t}};
\t\t\tname = Release;
\t\t}};
\t\t{IDS['appDebug']} /* Debug */ = {{
\t\t\tisa = XCBuildConfiguration;
\t\t\tbaseConfigurationReference = {IDS['configXcconfig']} /* Config.xcconfig */;
\t\t\tbuildSettings = {{
\t\t\t\tASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
\t\t\t\tASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME = AccentColor;
\t\t\t\tCODE_SIGN_ENTITLEMENTS = EdgewayApp/EdgewayApp.entitlements;
\t\t\t\tGENERATE_INFOPLIST_FILE = NO;
\t\t\t\tINFOPLIST_FILE = EdgewayApp/Info.plist;
\t\t\t\tLD_RUNPATH_SEARCH_PATHS = (
\t\t\t\t\t"$(inherited)",
\t\t\t\t\t"@executable_path/Frameworks",
\t\t\t\t);
\t\t\t\tOTHER_LDFLAGS = (
\t\t\t\t\t"$(inherited)",
\t\t\t\t\t"-ObjC",
\t\t\t\t);
\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = "$(BUNDLE_ID)";
\t\t\t\tPRODUCT_MODULE_NAME = EdgewayApp;
\t\t\t\tPRODUCT_NAME = Edgeway;
\t\t\t}};
\t\t\tname = Debug;
\t\t}};
\t\t{IDS['appRelease']} /* Release */ = {{
\t\t\tisa = XCBuildConfiguration;
\t\t\tbaseConfigurationReference = {IDS['configXcconfig']} /* Config.xcconfig */;
\t\t\tbuildSettings = {{
\t\t\t\tASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
\t\t\t\tASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME = AccentColor;
\t\t\t\tCODE_SIGN_ENTITLEMENTS = EdgewayApp/EdgewayApp.entitlements;
\t\t\t\tGENERATE_INFOPLIST_FILE = NO;
\t\t\t\tINFOPLIST_FILE = EdgewayApp/Info.plist;
\t\t\t\tLD_RUNPATH_SEARCH_PATHS = (
\t\t\t\t\t"$(inherited)",
\t\t\t\t\t"@executable_path/Frameworks",
\t\t\t\t);
\t\t\t\tOTHER_LDFLAGS = (
\t\t\t\t\t"$(inherited)",
\t\t\t\t\t"-ObjC",
\t\t\t\t);
\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = "$(BUNDLE_ID)";
\t\t\t\tPRODUCT_MODULE_NAME = EdgewayApp;
\t\t\t\tPRODUCT_NAME = Edgeway;
\t\t\t}};
\t\t\tname = Release;
\t\t}};
\t\t{IDS['tunnelDebug']} /* Debug */ = {{
\t\t\tisa = XCBuildConfiguration;
\t\t\tbaseConfigurationReference = {IDS['configXcconfig']} /* Config.xcconfig */;
\t\t\tbuildSettings = {{
\t\t\t\tAPPLICATION_EXTENSION_API_ONLY = YES;
\t\t\t\tCODE_SIGN_ENTITLEMENTS = PacketTunnel/PacketTunnel.entitlements;
\t\t\t\tGENERATE_INFOPLIST_FILE = NO;
\t\t\t\tINFOPLIST_FILE = PacketTunnel/Info.plist;
\t\t\t\tLD_RUNPATH_SEARCH_PATHS = (
\t\t\t\t\t"$(inherited)",
\t\t\t\t\t"@executable_path/Frameworks",
\t\t\t\t\t"@executable_path/../../Frameworks",
\t\t\t\t);
\t\t\t\tOTHER_LDFLAGS = (
\t\t\t\t\t"$(inherited)",
\t\t\t\t\t"-ObjC",
\t\t\t\t);
\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = "$(TUNNEL_BUNDLE_ID)";
\t\t\t\tPRODUCT_NAME = PacketTunnel;
\t\t\t\tSKIP_INSTALL = YES;
\t\t\t}};
\t\t\tname = Debug;
\t\t}};
\t\t{IDS['tunnelRelease']} /* Release */ = {{
\t\t\tisa = XCBuildConfiguration;
\t\t\tbaseConfigurationReference = {IDS['configXcconfig']} /* Config.xcconfig */;
\t\t\tbuildSettings = {{
\t\t\t\tAPPLICATION_EXTENSION_API_ONLY = YES;
\t\t\t\tCODE_SIGN_ENTITLEMENTS = PacketTunnel/PacketTunnel.entitlements;
\t\t\t\tGENERATE_INFOPLIST_FILE = NO;
\t\t\t\tINFOPLIST_FILE = PacketTunnel/Info.plist;
\t\t\t\tLD_RUNPATH_SEARCH_PATHS = (
\t\t\t\t\t"$(inherited)",
\t\t\t\t\t"@executable_path/Frameworks",
\t\t\t\t\t"@executable_path/../../Frameworks",
\t\t\t\t);
\t\t\t\tOTHER_LDFLAGS = (
\t\t\t\t\t"$(inherited)",
\t\t\t\t\t"-ObjC",
\t\t\t\t);
\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = "$(TUNNEL_BUNDLE_ID)";
\t\t\t\tPRODUCT_NAME = PacketTunnel;
\t\t\t\tSKIP_INSTALL = YES;
\t\t\t}};
\t\t\tname = Release;
\t\t}};
/* End XCBuildConfiguration section */

/* Begin XCConfigurationList section */
\t\t{IDS['projConfigList']} /* Build configuration list for PBXProject "Edgeway" */ = {{
\t\t\tisa = XCConfigurationList;
\t\t\tbuildConfigurations = (
\t\t\t\t{IDS['projDebug']} /* Debug */,
\t\t\t\t{IDS['projRelease']} /* Release */,
\t\t\t);
\t\t\tdefaultConfigurationIsVisible = 0;
\t\t\tdefaultConfigurationName = Release;
\t\t}};
\t\t{IDS['appConfigList']} /* Build configuration list for PBXNativeTarget "Edgeway" */ = {{
\t\t\tisa = XCConfigurationList;
\t\t\tbuildConfigurations = (
\t\t\t\t{IDS['appDebug']} /* Debug */,
\t\t\t\t{IDS['appRelease']} /* Release */,
\t\t\t);
\t\t\tdefaultConfigurationIsVisible = 0;
\t\t\tdefaultConfigurationName = Release;
\t\t}};
\t\t{IDS['tunnelConfigList']} /* Build configuration list for PBXNativeTarget "PacketTunnel" */ = {{
\t\t\tisa = XCConfigurationList;
\t\t\tbuildConfigurations = (
\t\t\t\t{IDS['tunnelDebug']} /* Debug */,
\t\t\t\t{IDS['tunnelRelease']} /* Release */,
\t\t\t);
\t\t\tdefaultConfigurationIsVisible = 0;
\t\t\tdefaultConfigurationName = Release;
\t\t}};
/* End XCConfigurationList section */
\t}};
\trootObject = {IDS['project']} /* Project object */;
}}
"""


def generate_scheme() -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1500" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
            <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{IDS['appTarget']}" BuildableName = "Edgeway.app" BlueprintName = "Edgeway" ReferencedContainer = "container:Edgeway.xcodeproj"/>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <LaunchAction buildConfiguration = "Debug" selectedDebuggerIdentifier = "Xcode.DebuggerFoundation.Debugger.LLDB" selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB" launchStyle = "0" useCustomWorkingDirectory = "NO" ignoresPersistentStateOnLaunch = "NO" debugDocumentVersioning = "YES" debugServiceExtension = "internal" allowLocationSimulation = "YES">
      <BuildableProductRunnable runnableDebuggingMode = "0">
         <BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{IDS['appTarget']}" BuildableName = "Edgeway.app" BlueprintName = "Edgeway" ReferencedContainer = "container:Edgeway.xcodeproj"/>
      </BuildableProductRunnable>
   </LaunchAction>
   <ArchiveAction buildConfiguration = "Release" revealArchiveInOrganizer = "YES"/>
</Scheme>
"""


def main():
    os.makedirs(SCHEME_DIR, exist_ok=True)
    with open(os.path.join(PROJ_DIR, "project.pbxproj"), "w") as f:
        f.write(generate_pbxproj())
    with open(os.path.join(SCHEME_DIR, "Edgeway.xcscheme"), "w") as f:
        f.write(generate_scheme())
    print("Generated", PROJ_DIR)


if __name__ == "__main__":
    main()
