// Inspect local framework metadata and the read-only regional eligibility gate.
// Reports metadata, catalog counts and selected built-in Apple app records.
// Never reads notification contents or enumerates personal application names.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <stdbool.h>
#include <mach-o/getsect.h>
#include <signal.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif
#include <sys/sysctl.h>

typedef bool (*EligibilityGetter)(void) __attribute__((swiftcall));

static NSArray<NSString *> *notificationFlags(void) {
    return @[@"UNCOneness", @"UNCDaemonEnabled", @"UNCRemoteServicesNeeded"];
}

// RTLD_FIRST excludes dependency exports. Check the actual code symbol too.
// C has no runtime type encoding, so each call runs in a disposable process.
static void *codeExport(void *library, const char *name) {
    void *symbol = library ? dlsym(library, name) : NULL;
    if (!symbol) return NULL;
    void *address = symbol;
#if __has_feature(ptrauth_calls)
    address = ptrauth_strip(symbol, ptrauth_key_function_pointer);
#endif
    Dl_info info;
    if (!dladdr(address, &info) || info.dli_saddr != address || !info.dli_sname ||
        strcmp(info.dli_sname, name)) return NULL;
    unsigned long size = 0;
    const uint8_t *text = getsectiondata(info.dli_fbase, "__TEXT", "__text", &size);
    if (!text || (uintptr_t)address - (uintptr_t)text >= size) return NULL;
    return symbol;
}

@protocol EligibilityQuery
- (instancetype)initWithDomain:(uint64_t)domain error:(NSError **)error;
- (uint64_t)answer;
@end

static NSDictionary *eligibilityResult(uint64_t domain, int status, uint64_t answer) {
    NSMutableDictionary *result = [@{@"domain":@(domain), @"status":@(status),
                                     @"answer_raw":@(answer)} mutableCopy];
    // Preserve the observed RemoteNotificationsProperties rule for known
    // answers. A new enum value is observable but its meaning is unknown.
    if (status == 0 && answer <= 4)
        result[@"gate_passes"] = @((bool)(answer == 1 || answer == 4));
    return result;
}

static NSDictionary *probeGate(NSString *name) {
    int mode = RTLD_LAZY | RTLD_LOCAL | RTLD_FIRST;
    if ([notificationFlags() containsObject:name]) {
        void *library = dlopen("/System/Library/Frameworks/UserNotifications.framework/UserNotifications", mode);
        uint8_t (*getter)(void) = codeExport(library, name.UTF8String);
        if (!getter) return nil;
        uint8_t value = getter();
        return value <= 1 ? @{@"flag":@((bool)value)} : nil;
    }
    BOOL useQuery = [name isEqualToString:@"eligibility-query"];
    if (!useQuery && ![name isEqualToString:@"eligibility-answer"]) return nil;
    void *library = dlopen("/usr/lib/system/libsystem_eligibility.dylib", mode);
    uint64_t (*domainForName)(const char *) = codeExport(library, "os_eligibility_domain_for_name");
    if (!domainForName) return nil;
    uint64_t domain = domainForName("OS_ELIGIBILITY_DOMAIN_IRON");
    if (!domain || domain == UINT64_MAX) return nil;
    if (useQuery) {
        if (!dlopen("/System/Library/PrivateFrameworks/OSEligibility.framework/OSEligibility", mode)) return nil;
        Class cls = NSClassFromString(@"OSEligibilityQuery");
        Method init = class_getInstanceMethod(cls, @selector(initWithDomain:error:));
        Method answer = class_getInstanceMethod(cls, @selector(answer));
        if (!init || !answer || strcmp(method_getTypeEncoding(init), "@32@0:8Q16^@24") ||
            strcmp(method_getTypeEncoding(answer), "Q16@0:8")) return nil;
        NSError *error = nil;
        id<EligibilityQuery> query = [(id<EligibilityQuery>)[cls alloc] initWithDomain:domain error:&error];
        if (!query || error) return nil;
        return eligibilityResult(domain, 0, query.answer);
    }
    int (*readAnswer)(uint64_t, uint64_t *, void *, void *, void *) =
        codeExport(library, "os_eligibility_get_domain_answer");
    if (!readAnswer) return nil;
    uint64_t answer = 0;
    int status = readAnswer(domain, &answer, NULL, NULL, NULL);
    return eligibilityResult(domain, status, answer);
}

static NSDictionary *isolatedGate(NSString *name) {
    NSTask *task = [NSTask new];
    task.executableURL = NSBundle.mainBundle.executableURL;
    if (!task.executableURL) return nil;
    task.arguments = @[@"--notification-gate", name];
    NSPipe *pipe = [NSPipe pipe];
    task.standardOutput = pipe;
    task.standardError = NSFileHandle.fileHandleWithNullDevice;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    task.terminationHandler = ^(NSTask *child) {
        (void)child;
        dispatch_semaphore_signal(done);
    };
    if (![task launchAndReturnError:NULL]) return nil;
    // Five sequential probes fit inside the settings helper's 15s budget.
    if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC))) {
        if (task.running) kill(task.processIdentifier, SIGKILL);
        return nil;
    }
    if (task.terminationStatus || task.terminationReason != NSTaskTerminationReasonExit) return nil;
    NSData *data = [pipe.fileHandleForReading readDataToEndOfFile];
    id result = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    return [result isKindOfClass:NSDictionary.class] ? result : nil;
}

static void notificationPolicy(NSMutableDictionary *report) {
    char build[128] = {0};
    size_t size = sizeof(build);
    if (sysctlbyname("kern.osversion", build, &size, NULL, 0) == 0)
        report[@"os_build"] = @(build);
    Boolean present = false;
    Boolean allowed = CFPreferencesGetAppBooleanValue(CFSTR("allowiPhoneMirroring"),
        CFSTR("com.apple.applicationaccess"), &present);
    report[@"mirroring_policy_explicit"] = @((bool)present);
    // The inspected notification implementation permits an absent preference.
    if (present) report[@"mirroring_policy_allowed"] = @((bool)allowed);

    NSMutableDictionary *flags = [NSMutableDictionary dictionary];
    for (NSString *name in notificationFlags()) {
        id value = isolatedGate(name)[@"flag"];
        if (value && CFGetTypeID((__bridge CFTypeRef)value) == CFBooleanGetTypeID()) flags[name] = value;
    }
    report[@"notification_feature_flags"] = flags;
    NSDictionary *eligibility = isolatedGate(@"eligibility-query") ?: isolatedGate(@"eligibility-answer");
    if (eligibility) report[@"notification_eligibility"] = eligibility;
    report[@"notification_gate_abi_supported"] =
        @((bool)(flags.count == notificationFlags().count && eligibility[@"gate_passes"] != nil));
}

static NSArray *methods(Class cls) {
    NSMutableArray *result = [NSMutableArray array];
    unsigned count = 0;
    Method *list = class_copyMethodList(cls, &count);
    for (unsigned i = 0; i < count; i++) {
        NSString *name = NSStringFromSelector(method_getName(list[i]));
        if ([name hasPrefix:@"."]) continue;
        [result addObject:@{@"selector":name, @"encoding":@(method_getTypeEncoding(list[i]))}];
    }
    free(list);
    return [result sortedArrayUsingDescriptors:@[[NSSortDescriptor sortDescriptorWithKey:@"selector" ascending:YES]]];
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--notification-gate")) {
        @autoreleasepool {
            NSDictionary *result = probeGate(@(argv[2]));
            if (!result) return 1;
            NSData *json = [NSJSONSerialization dataWithJSONObject:result options:0 error:NULL];
            return json.length && fwrite(json.bytes, 1, json.length, stdout) == json.length ? 0 : 1;
        }
    }
    bool readSettings = argc == 2 && strcmp(argv[1], "--settings") == 0;
    bool launchMetadata = argc == 2 && strcmp(argv[1], "--launch-metadata") == 0;
    bool remoteAppCount = argc == 2 && strcmp(argv[1], "--remote-app-count") == 0;
    if (argc > 1 && !readSettings && !launchMetadata && !remoteAppCount) return 64;
    @autoreleasepool {
        NSMutableDictionary *report = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"schema_version"];
        if (remoteAppCount) {
            dlopen("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/LaunchServices", RTLD_LAZY | RTLD_LOCAL);
            Class cls = NSClassFromString(@"LSApplicationRecord");
            SEL selector = sel_registerName("remotePlaceholderEnumerator");
            Method method = class_getClassMethod(cls, selector);
            report[@"remote_catalog_verified"] = @NO;
            if (method && !strcmp(method_getTypeEncoding(method), "@16@0:8")) {
                id enumerator = ((id (*)(id, SEL))objc_msgSend)(cls, selector);
                report[@"enumerator_class"] = enumerator ? NSStringFromClass([enumerator class]) : @"unavailable";
                if ([enumerator isKindOfClass:NSEnumerator.class]) {
                    NSUInteger count = 0;
                    id item = nil;
                    NSMutableArray *knownApps = [NSMutableArray array];
                    NSMutableArray *knownRecords = [NSMutableArray array];
                    NSSet *builtins = [NSSet setWithArray:@[@"com.apple.Preferences", @"com.apple.mobilecal", @"com.apple.mobiletimer"]];
                    while (count < 10000 && (item = [enumerator nextObject])) {
                        count++;
                        if (count == 1) {
                            report[@"record_class"] = NSStringFromClass([item class]);
                            report[@"record_methods"] = methods([item class]);
                        }
                        SEL bundleSelector = sel_registerName("bundleIdentifier");
                        Method bundleGetter = class_getInstanceMethod([item class], bundleSelector);
                        if (bundleGetter && !strcmp(method_getTypeEncoding(bundleGetter), "@16@0:8")) {
                            id bundle = ((id (*)(id, SEL))objc_msgSend)(item, bundleSelector);
                            if ([builtins containsObject:bundle]) {
                                [knownApps addObject:bundle];
                                SEL urlSelector = sel_registerName("URL");
                                Method urlGetter = class_getInstanceMethod([item class], urlSelector);
                                if (urlGetter && !strcmp(method_getTypeEncoding(urlGetter), "@16@0:8")) {
                                    id url = ((id (*)(id, SEL))objc_msgSend)(item, urlSelector);
                                    if ([url isKindOfClass:NSURL.class])
                                        [knownRecords addObject:@{@"bundle_id":bundle, @"url":[url absoluteString]}];
                                }
                            }
                        }
                    }
                    report[@"remote_placeholder_count"] = @(count);
                    report[@"count_capped"] = @((bool)(count == 10000));
                    report[@"known_apple_apps"] = knownApps;
                    report[@"known_apple_records"] = knownRecords;
                }
            }
            NSData *data = [NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:NULL];
            fwrite(data.bytes, 1, data.length, stdout); fputc('\n', stdout);
            return 0;
        }
        if (launchMetadata) {
            dlopen("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/LaunchServices", RTLD_LAZY | RTLD_LOCAL);
            dlopen("/System/Library/PrivateFrameworks/RunningBoardServices.framework/RunningBoardServices", RTLD_LAZY | RTLD_LOCAL);
            dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_LAZY | RTLD_LOCAL);
            for (NSString *name in @[@"RBSLaunchRequest", @"RBSLaunchContext", @"RBSProcessIdentity", @"_LSDOpenClient", @"_LSOpenConfiguration", @"LSApplicationRecord", @"NSWorkspace", @"NSWorkspaceOpenConfiguration"]) {
                Class cls = NSClassFromString(name);
                report[name] = @{@"available":@(cls != Nil), @"instance_methods":methods(cls), @"class_methods":methods(object_getClass(cls))};
            }
            NSData *data = [NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:NULL];
            fwrite(data.bytes, 1, data.length, stdout); fputc('\n', stdout);
            return 0;
        }
        void *continuity = dlopen("/System/Library/PrivateFrameworks/ScreenContinuityServices.framework/ScreenContinuityServices", RTLD_LAZY | RTLD_LOCAL);
        EligibilityGetter eligible = continuity ? (EligibilityGetter)dlsym(continuity,
            "$s24ScreenContinuityServices0B11EligibilityV25isiPhoneMirroringEligibleSbvgZ") : NULL;
        report[@"eligibility_getter_available"] = @(eligible != NULL);
        if (eligible) report[@"continuity_eligible"] = @(eligible());
        report[@"notifications_framework_loaded"] = @(dlopen("/System/Library/PrivateFrameworks/UserNotificationsSettings.framework/UserNotificationsSettings", RTLD_LAZY | RTLD_LOCAL) != NULL);
        NSMutableDictionary *classes = [NSMutableDictionary dictionary];
        for (NSString *name in @[@"UNNotificationSettingsCenter", @"UNNotificationSystemSettings", @"UNUserNotificationSettingsServiceConnection"]) {
            Class cls = NSClassFromString(name);
            classes[name] = @{@"available":@(cls != Nil), @"instance_methods":methods(cls), @"class_methods":methods(object_getClass(cls))};
        }
        report[@"classes"] = classes;
        if (readSettings) {
            notificationPolicy(report);
            // Exact signatures are checked before calling the private getters.
            // Keep the raw enum: a settings value alone does not prove delivery.
            Class cls = NSClassFromString(@"UNNotificationSettingsCenter");
            SEL current = sel_registerName("currentNotificationSettingsCenter");
            SEL system = sel_registerName("notificationSystemSettings");
            SEL remote = sel_registerName("remoteNotificationsSetting");
            Method factory = class_getClassMethod(cls, current);
            Method getter = class_getInstanceMethod(cls, system);
            Method setting = class_getInstanceMethod(NSClassFromString(@"UNNotificationSystemSettings"), remote);
            if (factory && getter && setting && !strcmp(method_getTypeEncoding(factory), "@16@0:8") &&
                !strcmp(method_getTypeEncoding(getter), "@16@0:8") && !strcmp(method_getTypeEncoding(setting), "q16@0:8")) {
                report[@"notification_settings_signature_supported"] = @YES;
                id center = ((id (*)(id, SEL))objc_msgSend)(cls, current);
                id settings = center ? ((id (*)(id, SEL))objc_msgSend)(center, system) : nil;
                report[@"notification_settings_returned"] = @((bool)(settings != nil));
                if ([settings isKindOfClass:NSClassFromString(@"UNNotificationSystemSettings")]) {
                    report[@"remote_notifications_setting_raw"] = @(((NSInteger (*)(id, SEL))objc_msgSend)(settings, remote));
                    // Read Apple's own rendering of this field rather than
                    // assuming its private enum matches the public SDK enum.
                    NSString *description = [settings description];
                    NSRegularExpression *pattern = [NSRegularExpression regularExpressionWithPattern:
                        @"remoteNotificationsSetting:\\s*(NotSupported|Disabled|Enabled)(?=[,;> ])"
                        options:0 error:NULL];
                    NSTextCheckingResult *match = [pattern firstMatchInString:description options:0
                        range:NSMakeRange(0, description.length)];
                    if (match) report[@"remote_notifications_setting_label"] =
                        [description substringWithRange:[match rangeAtIndex:1]];
                }
            } else report[@"notification_settings_signature_supported"] = @NO;
        }
        report[@"native_notifications_verified"] = @NO;
        report[@"native_app_launch_verified"] = @NO;
        NSData *json = [NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:NULL];
        fwrite(json.bytes, 1, json.length, stdout);
        fputc('\n', stdout);
    }
    return 0;
}
