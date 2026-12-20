// Stand-in for the wrapper and the Objective-C classes it re-exports.
#import <Foundation/Foundation.h>

__attribute__((naked, noinline, used)) void AWDLTrafficRegistrationServiceRemoteScreen(void) {
    __asm__(".byte 0x55,0x48,0x89,0xe5,0x31,0xc0,0x5d,0xc3");
}

@interface AWDLTrafficRegistrationConfiguration : NSObject
@property(copy) id uniqueIdentifier;
@property(strong) id peer;
@end
@implementation AWDLTrafficRegistrationConfiguration
- (instancetype)initWithUniqueIdentifier:(id)identifier peerAddress:(id)peer {
    self = [super init];
    if (self) {
        _uniqueIdentifier = [identifier copy];
        _peer = peer;
    }
    return self;
}
@end

@interface WiFiP2PTrafficRegistrationReservation : NSObject
@property(copy) id service;
@end
@implementation WiFiP2PTrafficRegistrationReservation
- (instancetype)initForService:(id)service {
    self = [super init];
    if (self) _service = [service copy];
    return self;
}
- (id)trafficRegistrationConfiguration {
    return [[AWDLTrafficRegistrationConfiguration alloc] initWithUniqueIdentifier:self.service peerAddress:nil];
}
@end
