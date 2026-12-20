// Exercise local framework resolution and the string-only decoder in isolation.
#include "../src/mirroring/awdl-service.m"
#include <assert.h>
#include <stdio.h>

static NSString *decode_identifier(id configuration) {
    NSString *key = @"AWDLTrafficRegistrationConfiguration.uniqueIdentifierKey";
    NSKeyedArchiver *writer = [[NSKeyedArchiver alloc] initRequiringSecureCoding:YES];
    [writer encodeObject:[configuration valueForKey:@"uniqueIdentifier"] forKey:key];
    [writer finishEncoding];
    NSError *error = nil;
    NSKeyedUnarchiver *reader = [[NSKeyedUnarchiver alloc] initForReadingFromData:writer.encodedData error:&error];
    assert(reader && !error);
    reader.decodingFailurePolicy = NSDecodingFailurePolicySetErrorAndReturn;
    NSString *identifier = [reader decodeObjectOfClass:NSString.class forKey:key];
    [reader finishDecoding];
    return reader.error ? nil : identifier;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        assert(argc == 3);
        const char *framework = argv[1];
        const char *symbol = "AWDLTrafficRegistrationServiceRemoteScreen";
        const char *name = "WiFiP2PTrafficRegistrationReservation";
        bool upstream = !strcmp(argv[2], "upstream");
        if (upstream || !strcmp(argv[2], "local")) {
            assert(dlopen(framework, RTLD_LOCAL | RTLD_NOW));
            assert(objc_getClass(name));
        } else {
            assert(!objc_getClass(name));
        }
        assert(!dlsym(RTLD_DEFAULT, symbol));
        if (!upstream) {
            assert(repair_service(framework));
            assert(repair_service(framework));
        }
        assert(!dlsym(RTLD_DEFAULT, symbol));
        void *handle = dlopen(framework, RTLD_LOCAL | RTLD_NOLOAD);
        assert(handle);
        const void *address = dlsym(handle, symbol);
        assert(address);
        assert(known_stub(address) != upstream);
        uintptr_t bits;
        memcpy(&bits, address, sizeof(bits));
        __unsafe_unretained id serviceValue = (__bridge id)(void *)bits;
        if (upstream) {
            assert([serviceValue isKindOfClass:NSString.class]);
            assert([serviceValue isEqual:@"RemoteScreen"]);
        }

        Class reservation = objc_getClass(name);
        SEL service = sel_registerName("initForService:");
        ReservationInit reserve = (ReservationInit)class_getMethodImplementation(reservation, service);
        id item = reserve([reservation alloc], service, serviceValue);
        assert([[item valueForKey:@"service"] isEqual:@"RemoteScreen"]);
        assert([decode_identifier([item valueForKey:@"trafficRegistrationConfiguration"]) isEqual:@"RemoteScreen"]);

        Class configuration = objc_getClass("AWDLTrafficRegistrationConfiguration");
        SEL selector = sel_registerName("initWithUniqueIdentifier:peerAddress:");
        ConfigurationInit create = (ConfigurationInit)class_getMethodImplementation(configuration, selector);
        NSObject *peer = [NSObject new];
        id direct = create([configuration alloc], selector, serviceValue, peer);
        assert([decode_identifier(direct) isEqual:@"RemoteScreen"]);
        assert([direct valueForKey:@"peer"] == peer);
        id ordinary = create([configuration alloc], selector, @"AirPlay", peer);
        assert([decode_identifier(ordinary) isEqual:@"AirPlay"]);
        id empty = create([configuration alloc], selector, nil, nil);
        assert(![empty valueForKey:@"uniqueIdentifier"]);
        NSDate *date = [NSDate dateWithTimeIntervalSinceReferenceDate:123456];
        id unrelated = create([configuration alloc], selector, date, peer);
        assert([[unrelated valueForKey:@"uniqueIdentifier"] isEqual:date]);
        assert(!decode_identifier(unrelated));
        if (upstream) {
            assert(!repair_service(framework));
            assert(class_getMethodImplementation(reservation, service) == (IMP)reserve);
            assert(class_getMethodImplementation(configuration, selector) == (IMP)create);
        }
        printf("PASS: %s AWDL framework, reservation and configuration decoding\n", argv[2]);
    }
    return 0;
}
