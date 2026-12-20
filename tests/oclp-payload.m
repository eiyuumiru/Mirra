// Standalone consumer for the rebuilt wireless payload. No Mirra runtime.
#import <Foundation/Foundation.h>
#include <assert.h>
#include <dlfcn.h>
#include <objc/runtime.h>
#include <stdio.h>

@interface NSObject (Wireless)
- (instancetype)initForService:(NSString *)service;
- (NSString *)service;
- (id)trafficRegistrationConfiguration;
- (NSString *)uniqueIdentifier;
@end

static void round_trip(Class reservation, Class configuration, NSString *service) {
    id item = [[reservation alloc] initForService:service];
    assert([[item service] isEqual:service]);
    id value = [item trafficRegistrationConfiguration];
    assert([value isKindOfClass:configuration]);
    assert([[value uniqueIdentifier] isEqual:service]);

    NSError *error = nil;
    NSData *archive = [NSKeyedArchiver archivedDataWithRootObject:value requiringSecureCoding:YES error:&error];
    assert(archive && !error);
    id decoded = [NSKeyedUnarchiver unarchivedObjectOfClass:configuration fromData:archive error:&error];
    assert(decoded && !error);
    assert([[decoded uniqueIdentifier] isEqual:service]);
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        assert(argc == 2);
        void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
        if (!handle) {
            fprintf(stderr, "%s\n", dlerror());
            return 1;
        }
        const void *symbol = dlsym(handle, "AWDLTrafficRegistrationServiceRemoteScreen");
        Dl_info image;
        assert(symbol && dladdr(symbol, &image));
        assert(!strcmp(image.dli_fname, argv[1]));
        NSString *service = [*(NSString *const __unsafe_unretained *)symbol copy];
        assert([service isKindOfClass:NSString.class] && [service isEqual:@"RemoteScreen"]);

        Class reservation = objc_getClass("WiFiP2PTrafficRegistrationReservation");
        Class configuration = objc_getClass("AWDLTrafficRegistrationConfiguration");
        assert(reservation && configuration);
        NSString *folder = @(argv[1]).stringByDeletingLastPathComponent;
        NSString *library = [folder stringByAppendingPathComponent:@"WiFiPeerToPeerOld.dylib"];
        assert([library isEqual:@(class_getImageName(reservation))]);
        assert([library isEqual:@(class_getImageName(configuration))]);
        for (int i = 0; i < 32; i++) {
            @autoreleasepool {
                round_trip(reservation, configuration, service);
                round_trip(reservation, configuration, @"AirPlay");
            }
        }
        puts("PASS: 32 RemoteScreen and 32 AirPlay reservation and secure coding round trips");
    }
    return 0;
}
