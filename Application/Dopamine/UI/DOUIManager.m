//
//  DOUIManager.m
//  Dopamine
//
//  Created by tomt000 on 24/01/2024.
//

#import "DOUIManager.h"
#import "DOEnvironmentManager.h"
#import "DOExploitManager.h"
#import "DOThemeManager.h"
#import "DOTheme.h"
#import "NSString+Version.h"
#import <pthread.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>

@implementation DOUIManager

+ (instancetype)sharedInstance
{
    static DOUIManager *sharedInstance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        sharedInstance = [[DOUIManager alloc] init];
    });
    return sharedInstance;
}

- (id)init
{
    if (self = [super init]){
        _bootlogoPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bootlogo.png"];
        _preferenceManager = [DOPreferenceManager sharedManager];
        _logRecord = [NSMutableArray new];
        _logLock = [NSLock new];
    }
    return self;
}

- (BOOL)isUpdateAvailable
{
    NSString *latestVersion = [self getLatestReleaseTag];
    NSString *currentVersion = [self getLaunchedReleaseTag];
    return [latestVersion numericalVersionRepresentation] > [currentVersion numericalVersionRepresentation];
}

- (NSArray *)getUpdatesInRange:(NSString *)start end:(NSString *)end
{
    NSArray *releases = [self getLatestReleases];
    if (releases.count == 0)
        return @[];

    long long startVersion = [start numericalVersionRepresentation];
    long long endVersion = [end numericalVersionRepresentation];
    NSMutableArray *updates = [NSMutableArray new];
    for (NSDictionary *release in releases) {
        NSString *version = release[@"tag_name"];
        NSNumber *prerelease = release[@"prerelease"];
        if ([prerelease boolValue]) {
            // Skip prereleases
            continue;
        }
        long long numericalVersion = [version numericalVersionRepresentation];
        if (numericalVersion > startVersion && numericalVersion <= endVersion) {
            [updates addObject:release];
        }
    }
    return updates;
}

- (NSArray *)getLatestReleases
{
    static dispatch_once_t onceToken;
    static NSArray *releases;
    dispatch_once(&onceToken, ^{
        NSURL *url = [NSURL URLWithString:@"https://api.github.com/repos/roothide/Dopamine-roothide/releases"];
        NSData *data = [NSData dataWithContentsOfURL:url];
        if (data) {
            NSError *error;
            releases = [NSJSONSerialization JSONObjectWithData:data options:kNilOptions error:&error];
            if (error)
            {
                onceToken = 0;
                releases = @[];
            }
        }
    });
    return releases;
}

- (BOOL)environmentUpdateAvailable
{
    if (![[DOEnvironmentManager sharedManager] jailbrokenVersion])
        return NO;

/********************************************** roothide specfic ***********************************/
    NSString *jailbrokenVersion = [[DOEnvironmentManager sharedManager] jailbrokenVersionRootHide];
/********************************************** roothide specfic ***********************************/
    NSString *launchedVersion = [self getLaunchedReleaseTag];
    
    return [launchedVersion numericalVersionRepresentation] > [jailbrokenVersion numericalVersionRepresentation];
}

- (bool)launchedReleaseNeedsManualUpdate
{
    NSString *launchedTag = [self getLaunchedReleaseTag];
    NSDictionary *launchedVersion;
    for (NSDictionary *release in [self getLatestReleases]) {
        if ([release[@"tag_name"] isEqualToString:launchedTag]) {
            launchedVersion = release;
            break;
        }
    }
    if (!launchedVersion)
        return false;
    return [launchedVersion[@"body"] containsString:@"*Manual Updates*"];
}

- (NSString*)getLatestReleaseTag
{
    NSArray *releases = [self getLatestReleases];
    for (NSDictionary *release in releases) {
        NSNumber *prerelease = release[@"prerelease"];
        if ([prerelease boolValue]) {
            continue;
        }
        return release[@"tag_name"];
    }
    return nil;
}

- (NSString*)getLaunchedReleaseTag
{
/******************************************************** roothide specfic *******************************************************/
    return [[[[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] componentsSeparatedByString:@"-"] lastObject];
/*********************************************************************************************************************************/
}

- (NSArray*)availablePackageManagers
{
    NSString *path = [[NSBundle mainBundle] pathForResource:@"PkgManagers" ofType:@"plist"];
    return [NSArray arrayWithContentsOfFile:path];
}

- (NSArray*)enabledPackageManagerKeys
{
    NSArray *enabledPkgManagers = [_preferenceManager preferenceValueForKey:@"enabledPkgManagers"] ?: @[];
    NSMutableArray *enabledKeys = [NSMutableArray new];
    NSArray *availablePkgManagers = [self availablePackageManagers];

    [availablePkgManagers enumerateObjectsUsingBlock:^(id  _Nonnull obj, NSUInteger idx, BOOL * _Nonnull stop) {
        NSString *key = obj[@"Key"];
        if ([enabledPkgManagers containsObject:key]) {
            [enabledKeys addObject:key];
        }
    }];

    return enabledKeys;
}

- (NSArray*)enabledPackageManagers
{
    NSMutableArray *enabledPkgManagers = [NSMutableArray new];
    NSArray *enabledKeys = [self enabledPackageManagerKeys];

    [[self availablePackageManagers] enumerateObjectsUsingBlock:^(id  _Nonnull obj, NSUInteger idx, BOOL * _Nonnull stop) {
        NSString *key = obj[@"Key"];
        if ([enabledKeys containsObject:key]) {
            [enabledPkgManagers addObject:obj];
        }
    }];

    return enabledPkgManagers;
}

- (void)resetPackageManagers
{
    [_preferenceManager removePreferenceValueForKey:@"enabledPkgManagers"];
}

- (void)resetSettings
{
    [_preferenceManager removePreferenceValueForKey:@"verboseLogsEnabled"];
    [_preferenceManager removePreferenceValueForKey:@"tweakInjectionEnabled"];
    [self resetPackageManagers];
}

- (void)setPackageManager:(NSString*)key enabled:(BOOL)enabled
{
    NSMutableArray *pkgManagers = [self enabledPackageManagerKeys].mutableCopy;
    
    if (enabled && ![pkgManagers containsObject:key]) {
        [pkgManagers addObject:key];
    }
    else if (!enabled && [pkgManagers containsObject:key]) {
        [pkgManagers removeObject:key];
    }

    [_preferenceManager setPreferenceValue:pkgManagers forKey:@"enabledPkgManagers"];
}

- (BOOL)isDebug
{
    NSNumber *debug = [_preferenceManager preferenceValueForKey:@"verboseLogsEnabled"];
    BOOL verbose = debug == nil ? NO : [debug boolValue];
    return verbose || [self extendedDebugLoggingEnabled];
}

- (BOOL)extendedDebugLoggingEnabled
{
    NSNumber *value = [_preferenceManager preferenceValueForKey:@"extendedDebugLoggingEnabled"];
    return value == nil ? NO : value.boolValue;
}

- (BOOL)experimentalModeEnabled
{
    NSNumber *value = [_preferenceManager preferenceValueForKey:@"experimentalModeEnabled"];
    return value == nil ? NO : value.boolValue;
}

- (BOOL)isExperimentalVersion
{
    return [NSProcessInfo processInfo].operatingSystemVersion.majorVersion >= 27;
}

- (NSURL *)debugLogFileURL
{
    return _debugLogFileURL;
}

- (NSDateFormatter *)debugLogTimestampFormatter
{
    if (!_debugLogTimestampFormatter) {
        _debugLogTimestampFormatter = [[NSDateFormatter alloc] init];
        _debugLogTimestampFormatter.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss.SSSZ";
        _debugLogTimestampFormatter.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        _debugLogTimestampFormatter.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
    }
    return _debugLogTimestampFormatter;
}

- (void)ensureDebugLogHandle
{
    if (_debugLogHandle) return;

    NSFileManager *fileManager = [NSFileManager defaultManager];
    NSURL *documents = [[fileManager URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask] firstObject];
    if (!documents) return;

    NSURL *directory = [documents URLByAppendingPathComponent:@"DopamineDebug" isDirectory:YES];
    [fileManager createDirectoryAtURL:directory withIntermediateDirectories:YES attributes:nil error:nil];

    NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
    formatter.dateFormat = @"yyyyMMdd-HHmmss";
    formatter.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    NSString *fileName = [NSString stringWithFormat:@"session-%@.ndjson", [formatter stringFromDate:[NSDate date]]];
    NSURL *fileURL = [directory URLByAppendingPathComponent:fileName];
    if (![fileManager createFileAtPath:fileURL.path contents:[NSData data] attributes:nil]) return;

    _debugLogFileURL = fileURL;
    _debugLogHandle = [NSFileHandle fileHandleForWritingToURL:fileURL error:nil];
}

- (void)logEvent:(NSString *)event category:(NSString *)category payload:(NSDictionary *)payload
{
    // Diagnostics must never change the jailbreak flow or crash the app.
    if (![self extendedDebugLoggingEnabled] && ![self experimentalModeEnabled]) return;

    @synchronized (self) {
        @try {
            [self ensureDebugLogHandle];
            if (!_debugLogHandle) return;

            NSMutableDictionary *entry = [NSMutableDictionary dictionary];
            entry[@"ts"] = [[self debugLogTimestampFormatter] stringFromDate:[NSDate date]];
            entry[@"category"] = category ?: @"general";
            entry[@"event"] = event ?: @"";
            if (payload.count) entry[@"data"] = payload;

            NSData *json = [NSJSONSerialization dataWithJSONObject:entry options:0 error:nil];
            if (!json) return;
            NSMutableData *line = json.mutableCopy;
            [line appendBytes:"\n" length:1];
            [_debugLogHandle writeData:line];
        }
        @catch (NSException *exception) {
            // Intentionally ignored: logging is best-effort only.
        }
    }
}

- (void)logEnvironmentSnapshot
{
    DOEnvironmentManager *environment = [DOEnvironmentManager sharedManager];
    DOExploitManager *exploits = [DOExploitManager sharedManager];

    struct utsname systemInfo;
    uname(&systemInfo);

    cpu_subtype_t cpuFamily = 0;
    size_t cpuFamilySize = sizeof(cpuFamily);
    sysctlbyname("hw.cpufamily", &cpuFamily, &cpuFamilySize, NULL, 0);

    NSMutableDictionary *data = [NSMutableDictionary dictionary];
    data[@"osVersion"] = NSProcessInfo.processInfo.operatingSystemVersionString;
    data[@"osMajor"] = @(NSProcessInfo.processInfo.operatingSystemVersion.majorVersion);
    data[@"machine"] = [NSString stringWithUTF8String:systemInfo.machine];
    data[@"cpuFamily"] = @(cpuFamily);
    data[@"isArm64e"] = @(environment.isArm64e);
    data[@"isSPTM"] = @(environment.isSPTM);
    data[@"isPACBypassRequired"] = @(environment.isPACBypassRequired);
    data[@"isPPLBypassRequired"] = @(environment.isPPLBypassRequired);
    data[@"isSupported"] = @(environment.isSupported);
    data[@"isJailbroken"] = @(environment.isJailbroken);
    data[@"kernelExploits"] = @([[exploits availableExploitsForType:EXPLOIT_TYPE_KERNEL] count]);
    data[@"pacBypasses"] = @([[exploits availableExploitsForType:EXPLOIT_TYPE_PAC] count]);
    data[@"pplBypasses"] = @([[exploits availableExploitsForType:EXPLOIT_TYPE_PPL] count]);
    data[@"experimentalMode"] = @(self.experimentalModeEnabled);
    data[@"extendedLogging"] = @(self.extendedDebugLoggingEnabled);

    [self logEvent:@"environment_snapshot" category:@"session" payload:data];
}

- (BOOL)enableTweaks
{
    NSNumber *tweaks = [_preferenceManager preferenceValueForKey:@"tweakInjectionEnabled"];
    return tweaks == nil ? YES : [tweaks boolValue];
}

- (void)sendLog:(NSString*)log debug:(BOOL)debug update:(BOOL)update
{
    if (!self.logView || !log)
        return;

    [_logLock lock];

    [self.logRecord addObject:log];

    NSDate *now = [NSDate date];
    NSMutableDictionary *logPayload = [@{@"debug": @(debug), @"update": @(update)} mutableCopy];
    if (_lastDebugLogDate) {
        logPayload[@"elapsedMs"] = @((NSInteger)([now timeIntervalSinceDate:_lastDebugLogDate] * 1000));
    }
    _lastDebugLogDate = now;
    [self logEvent:log category:@"log" payload:logPayload];

    BOOL isDebug = self.logView.class == DODebugLogView.class;
    if (debug && !isDebug) {
        [_logLock unlock];
        return;
    }
        
    
    if (update) {
        if ([self.logView respondsToSelector:@selector(updateLog:)]) {
            [self.logView updateLog:log];
        }
    }
    else {
        [self.logView showLog:log];
    }
    [_logLock unlock];
}

- (void)sendLog:(NSString*)log debug:(BOOL)debug
{
    [self sendLog:log debug:debug update:NO];
}

- (void)shareLogRecordFromView:(UIView *)sourceView
{
    if (self.logRecord.count == 0)
        return;

    NSString *log = [self.logRecord componentsJoinedByString:@"\n"];
    UIActivityViewController *activityViewController = [[UIActivityViewController alloc] initWithActivityItems:@[log] applicationActivities:nil];
    activityViewController.popoverPresentationController.sourceView = sourceView;
    activityViewController.popoverPresentationController.sourceRect = sourceView.bounds;
    [[UIApplication sharedApplication].keyWindow.rootViewController presentViewController:activityViewController animated:YES completion:nil];
}

- (void)completeJailbreak
{
    if (!self.logView)
        return;

    [self.logView didComplete];
}

- (void)observeFileDescriptor:(int)fd withCallback:(void (^)(char *line))callbackBlock
{
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        int stdout_pipe[2];
        int stdout_orig[2];
        if (pipe(stdout_pipe) != 0 || pipe(stdout_orig) != 0) {
            return;
        }

        dup2(fd, stdout_orig[1]);
        close(stdout_orig[0]);
        
        dup2(stdout_pipe[1], fd);
        close(stdout_pipe[1]);
        
        char cur = 0;
        char line[1024];
        int line_index = 0;
        ssize_t bytes_read;

        while ((bytes_read = read(stdout_pipe[0], &cur, sizeof(cur))) > 0) {
            @autoreleasepool {
                write(stdout_orig[1], &cur, bytes_read);

                if (cur == '\n') {
                    line[line_index] = '\0';
                    callbackBlock(line);
                    line_index = 0;
                } else {
                    if (line_index < sizeof(line) - 1) {
                        line[line_index++] = cur;
                    }
                }
            }
        }
        close(stdout_pipe[0]);
    });
}

- (void)startLogCapture
{
    [self observeFileDescriptor:STDOUT_FILENO withCallback:^(char *line) {
        NSString *str = [NSString stringWithUTF8String:line];
        [self sendLog:str debug:YES];
    }];
    
    [self observeFileDescriptor:STDERR_FILENO withCallback:^(char *line) {
        NSString *str = [NSString stringWithUTF8String:line];
        [self sendLog:str debug:YES];
    }];
}

- (NSString *)localizedStringForKey:(NSString*)key
{
    NSString *candidate = NSLocalizedString(key, nil);
    if ([candidate isEqualToString:key]) {
        if (!_fallbackLocalizations) {
            _fallbackLocalizations = [NSDictionary dictionaryWithContentsOfFile:[[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"en.lproj/Localizable.strings"]];
        }
        candidate = _fallbackLocalizations[key];
        if (!candidate) candidate = key;
    }
    return candidate;
}

- (UIImage *)renderBootLogo
{
    return [[[DOThemeManager sharedInstance] enabledTheme] generateBootLogo];
}

@end


NSString *DOLocalizedString(NSString *key)
{
    return [[DOUIManager sharedInstance] localizedStringForKey:key];
}
