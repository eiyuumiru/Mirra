// The old library supplies the classes. The broken wrapper adds a function
// in place of the RemoteScreen constant.
#import <Foundation/Foundation.h>

#ifndef AWDL_CLASSES_ONLY
__attribute__((naked, noinline, used)) void AWDLTrafficRegistrationServiceRemoteScreen(void) {
    __asm__(".byte 0x55,0x48,0x89,0xe5,0x31,0xc0,0x5d,0xc3");
}
#endif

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
