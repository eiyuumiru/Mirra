// Exercise the production hook without starting AVConference or decoding video.
#define VCPDecompressionSessionCreate fixtureCreate
#include "../src/mirroring/decoder-route.m"
#undef VCPDecompressionSessionCreate
#include <assert.h>

static NSDictionary *received;
static CFDictionaryRef receivedAttributes;
static CMVideoFormatDescriptionRef receivedFormat;
static const VTDecompressionOutputCallbackRecord *receivedCallback;
static VTDecompressionSessionRef *receivedSession;
static unsigned calls;
static NSMutableArray *history;     // every specification received, in order
static VTDecompressionSessionRef sessionAtEntry[4];
static OSStatus script[4];          // status per call since resetScript(); -123 afterwards
static unsigned scriptLength, scriptIndex;
static void resetScript(OSStatus first, OSStatus second, unsigned length) {
    script[0] = first; script[1] = second; scriptLength = length; scriptIndex = 0; history = [NSMutableArray array];
}

OSStatus fixtureCreate(CFAllocatorRef allocator, CMVideoFormatDescriptionRef format,
    CFDictionaryRef specification, CFDictionaryRef attributes,
    const VTDecompressionOutputCallbackRecord *callback, VTDecompressionSessionRef *session) {
    (void)allocator;
    calls++;
    received = [(__bridge NSDictionary *)specification copy];
    receivedFormat = format;
    receivedAttributes = attributes;
    receivedCallback = callback;
    receivedSession = session;
    if (history && scriptIndex < 4) {
        [history addObject:received ? received : (id)NSNull.null];
        sessionAtEntry[scriptIndex] = session ? *session : NULL;
    }
    OSStatus status = scriptIndex < scriptLength ? script[scriptIndex] : -123;
    scriptIndex++;
    // A failing create may leave junk in the out-parameter; the hook must reset it.
    if (status && session && history) *session = (VTDecompressionSessionRef)(uintptr_t)0x1;
    return status; // Preserve the original decoder's result, including errors.
}

static CMVideoFormatDescriptionRef formatFor(BOOL p3) {
    // Valid 16x16 baseline SPS with VUI colour primaries 12 or 1, plus PPS.
    const uint8_t wide[] = {0x67,0x42,0x00,0x1e,0xf4,0xf4,0xdc,0x30,0x34,0x04,0x08};
    const uint8_t standard[] = {0x67,0x42,0x00,0x1e,0xf4,0xf4,0xdc,0x04,0x34,0x04,0x08};
    const uint8_t pps[] = {0x68,0xce,0x3c,0x80};
    const uint8_t *sets[] = {p3 ? wide : standard, pps};
    const size_t sizes[] = {sizeof wide, sizeof pps};
    CMVideoFormatDescriptionRef format = NULL;
    assert(!CMVideoFormatDescriptionCreateFromH264ParameterSets(NULL, 2, sets, sizes, 4, &format));
    assert(primaries(format) == (p3 ? 12 : 1));
    return format;
}

static void check(CMVideoFormatDescriptionRef format, NSDictionary *options, BOOL removed) {
    NSDictionary *before = [options copy];
    NSDictionary *attributes = @{ @"PreserveThisAttribute": @YES };
    VTDecompressionOutputCallbackRecord callback = {NULL, NULL};
    VTDecompressionSessionRef session = NULL;
    unsigned previousCalls = calls;
    // Adapted calls succeed here (fallback is covered below); others keep the decoder's error.
    resetScript(removed ? 0 : -123, -123, 2);
    assert(routedCreate(NULL, format, (__bridge CFDictionaryRef)options,
        (__bridge CFDictionaryRef)attributes, &callback, &session) == (removed ? 0 : -123));
    assert(calls == previousCalls + 1);
    assert(receivedFormat == format && receivedAttributes == (__bridge CFDictionaryRef)attributes);
    assert(receivedCallback == &callback && receivedSession == &session);
    assert(!options || [options isEqual:before]);
    NSMutableDictionary *expected = [options mutableCopy];
    if (removed) [expected removeObjectForKey:@"NegotiationDetails"];
    assert((!received && !expected) || [received isEqual:expected]);
}

static OSStatus run(CMVideoFormatDescriptionRef format, id options, id attributes, BOOL withSession) {
    VTDecompressionOutputCallbackRecord callback = {NULL, NULL};
    VTDecompressionSessionRef session = NULL;
    return routedCreate(NULL, format, (__bridge CFDictionaryRef)options, (__bridge CFDictionaryRef)attributes,
        &callback, withSession ? &session : NULL);
}

int main(void) {
    @autoreleasepool {
        CMVideoFormatDescriptionRef p3 = formatFor(YES), standard = formatFor(NO), hevc = NULL, unknown = NULL;
        assert(!CMVideoFormatDescriptionCreate(NULL, kCMVideoCodecType_HEVC, 16, 16, NULL, &hevc));
        assert(!CMVideoFormatDescriptionCreate(NULL, kCMVideoCodecType_H264, 16, 16, NULL, &unknown));
        NSDictionary *fls = @{ @"NegotiationDetails": @"FLS", @"NegotiationDetailsBitField": @7,
            @"NegotiatedFLB": @YES, @"OtherOption": @"preserved" };
        setenv("MIRRA_NO_FLS", "1", 1);
        setenv("MIRRA_DECODER_POLICY", "fls_p3", 1);
        check(p3, fls, YES);
        check(standard, fls, NO);
        check(unknown, fls, NO);
        check(hevc, fls, NO);
        check(p3, @{ @"NegotiationDetails": @"OTHER" }, NO);
        check(p3, @{ @"NegotiationDetails": @"decoder=FLS;options=1" }, YES);
        check(p3, @{ @"NegotiationDetails": @42 }, NO);
        check(p3, @{ @"OtherOption": @1 }, NO);
        check(p3, nil, NO);
        setenv("MIRRA_DECODER_POLICY", "unknown-policy", 1);
        check(p3, fls, NO);
        setenv("MIRRA_DECODER_POLICY", "all_h264", 1);
        check(standard, fls, YES);
        check(p3, @{ @"NegotiationDetails": @"OTHER" }, YES);
        unsetenv("MIRRA_DECODER_POLICY");
        check(p3, fls, YES);
        unsetenv("MIRRA_NO_FLS");
        check(p3, fls, NO);
        setenv("MIRRA_NO_FLS", "1", 1);
        // Defensive skips: the original arguments pass through untouched.
        setenv("MIRRA_DECODER_POLICY", "all_h264", 1);
        unsigned before = calls;
        resetScript(0, 0, 4);
        assert(run(p3, fls, @"not a dictionary", YES) == 0);
        assert(calls == before + 1 && [received isEqual:fls]);
        resetScript(0, 0, 4);
        assert(run(p3, @{ @"NegotiationDetails": @42 }, nil, YES) == 0);
        assert([received[@"NegotiationDetails"] isEqual:@42]);
        resetScript(0, 0, 4);
        assert(run(p3, @{ @"NegotiationDetails": @[@"FLS"] }, nil, YES) == 0);
        assert([received[@"NegotiationDetails"] isEqual:@[@"FLS"]]);
        resetScript(0, 0, 4);
        assert(run(p3, fls, nil, NO) == 0);
        assert(receivedSession == NULL && [received isEqual:fls]);
        setenv("MIRRA_DECODER_POLICY", "unknown-policy", 1);
        resetScript(0, 0, 4);
        assert(run(p3, fls, nil, YES) == 0 && [received isEqual:fls]);
        setenv("MIRRA_DECODER_POLICY", "all_h264", 1);
        // Wrong-typed format object is passed through without being inspected.
        resetScript(0, 0, 4);
        assert(run((CMVideoFormatDescriptionRef)(__bridge CFTypeRef)@"not a format", fls, nil, YES) == 0);
        assert([received isEqual:fls]);
        // Adapted create succeeds: exactly one call, NegotiationDetails removed.
        before = calls; resetScript(0, 0, 4);
        assert(run(p3, fls, nil, YES) == 0 && calls == before + 1);
        assert(!received[@"NegotiationDetails"] && received[@"OtherOption"]);
        // Adapted create fails: second call gets the original dictionary and its status is returned.
        before = calls; resetScript(-77, 0, 2);
        assert(run(p3, fls, nil, YES) == 0 && calls == before + 2);
        assert(history.count == 2 && ![history[0] objectForKey:@"NegotiationDetails"]);
        assert([history[1] isEqual:fls]);
        assert(sessionAtEntry[1] == NULL);
        before = calls; resetScript(-77, -88, 2);
        assert(run(p3, fls, nil, YES) == -88 && calls == before + 2 && [history[1] isEqual:fls]);
        // Unadapted failure is returned as-is with no retry.
        before = calls; resetScript(-99, 0, 1);
        assert(run(p3, @{ @"OtherOption": @1 }, nil, YES) == -99 && calls == before + 1);
        // A failing hook-less call (disabled) is a plain passthrough.
        unsetenv("MIRRA_NO_FLS"); before = calls; resetScript(-5, 0, 1);
        assert(run(p3, fls, nil, YES) == -5 && calls == before + 1 && [received isEqual:fls]);
        setenv("MIRRA_NO_FLS", "1", 1);
        hookUnusable = YES; before = calls; resetScript(0, 0, 1);
        assert(run(p3, fls, nil, YES) == 0 && calls == before + 1 && [received isEqual:fls]);
        hookUnusable = NO;
        history = nil;
        CFRelease(p3); CFRelease(standard); CFRelease(hevc); CFRelease(unknown);
        printf("Decoder hook: %u cases passed\n", calls);
    }
    return 0;
}
