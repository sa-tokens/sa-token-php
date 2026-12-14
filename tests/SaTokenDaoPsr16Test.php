<?php

declare(strict_types=1);

namespace SaToken\Tests;

use PHPUnit\Framework\TestCase;
use SaToken\Dao\SaTokenDaoPsr16;

/**
 * SaTokenDaoPsr16 适配器测试
 *
 * 使用内存模拟 PSR-16 缓存实现，测试 DAO 适配层
 */
class SaTokenDaoPsr16Test extends TestCase
{
    protected SaTokenDaoPsr16 $dao;
    protected ArrayPsr16Cache $cache;

    protected function setUp(): void
    {
        $this->cache = new ArrayPsr16Cache();
        $this->dao = new SaTokenDaoPsr16($this->cache);
    }

    // ======== Basic CRUD ========

    public function testSetAndGet(): void
    {
        $this->dao->set('key1', 'value1');
        $this->assertEquals('value1', $this->dao->get('key1'));
    }

    public function testNewWritesUseOnlyTheOriginalPrimaryKey(): void
    {
        $cache = new class () extends StrictArrayPsr16Cache {
            /** @var list<string> */
            public array $writes = [];

            public function set(string $key, mixed $value, \DateInterval|int|null $ttl = null): bool
            {
                $this->writes[] = $key;
                return parent::set($key, $value, $ttl);
            }
        };
        $dao = new SaTokenDaoPsr16($cache);
        $key = 'satoken:login:token:example';
        $primary = 'sat_' . substr(hash('sha256', $key), 0, 60);

        $dao->set($key, 'first', 60);
        self::assertSame([$primary], $cache->writes);
        self::assertTrue($dao->compareAndSet($key, 'first', 'second', 60));
        self::assertTrue($dao->compareAndUpdate($key, 'second', 'third'));
        self::assertTrue($dao->compareAndExpire($key, 'third', 120));
        $dao->expire($key, -1);
        self::assertSame(-1, $dao->getTimeout($key));
        self::assertSame('third', $dao->getAndDelete($key));
        self::assertTrue($dao->setIfNotExists($key, '1'));
        self::assertSame(2, $dao->increment($key));
        self::assertSame([$primary], array_unique($cache->writes));
    }

    public function testConfirmsMainRecordWhenBackendReportsFailureAfterWriting(): void
    {
        $cache = new class () extends ArrayPsr16Cache {
            public function set(string $key, mixed $value, \DateInterval|int|null $ttl = null): bool
            {
                parent::set($key, $value, $ttl);
                return false;
            }
        };
        $dao = new SaTokenDaoPsr16($cache);
        $dao->set('record', 'value', 60);

        self::assertSame('value', $dao->get('record'));
        self::assertGreaterThan(0, $dao->getTimeout('record'));
    }

    public function testGroupedKeysUseFixedLabelsAndHashTheEntireLogicalKey(): void
    {
        $cache = new StrictArrayPsr16Cache();
        $dao = new SaTokenDaoPsr16($cache, groupedKeys: true);
        $groups = [
            'satoken:login:token:' => 'login.token',
            'satoken:login:v2:loginId:' => 'login.account',
            'satoken:login:lastActive:' => 'login.activity',
            'satoken:refresh:' => 'refresh.token',
            'satoken:refresh:used:' => 'refresh.used',
            'satoken:refreshMap:' => 'refresh.index',
            'satoken:refreshAccount:' => 'refresh.index',
            'satoken:session:' => 'session.account',
            'satoken:session:lock:' => 'lock',
            'satoken:tokenSession:' => 'session.token',
            'satoken:security:brute:' => 'security.brute',
            'satoken:blacklist:' => 'security.blacklist',
            'satoken:fingerprint:' => 'security.fingerprint',
            'satoken:audit:' => 'audit',
            'oauth2:rt:' => 'oauth2',
            'tenant:custom:' => 'other',
        ];
        foreach ($groups as $logical => $group) {
            $key = $logical . '示例:/{}@' . str_repeat('x', 100);
            $dao->set($key, $logical, 60);
            $prefix = 'sa_token.' . $group . '.';
            self::assertTrue($cache->has($prefix . substr(hash('sha256', $key), 0, 64 - strlen($prefix))));
            self::assertFalse($cache->has('sat_ttl_' . substr(hash('sha256', $key), 0, 56)));
            self::assertSame($logical, $dao->get($key));
        }
    }

    public function testGroupedOperationsNeverFallbackToLegacyValuesOrTtl(): void
    {
        $key = 'satoken:session:example';
        $hash = hash('sha256', $key);
        $primary = 'sat_' . substr($hash, 0, 60);
        $ttl = 'sat_ttl_' . substr($hash, 0, 56);
        $this->cache->set($primary, 'legacy');
        $this->cache->set($ttl, 'permanent');

        $grouped = new SaTokenDaoPsr16($this->cache, groupedKeys: true);
        self::assertNull($grouped->get($key));
        self::assertTrue($grouped->setIfNotExists($key, 'new', 60));
        self::assertTrue($grouped->compareAndUpdate($key, 'new', 'updated'));
        self::assertGreaterThan(0, $grouped->getTimeout($key));
        self::assertSame('updated', $grouped->getAndDelete($key));
        self::assertNull($grouped->get($key));
        self::assertSame('legacy', $this->dao->get($key));

        // A grouped record never borrows metadata from the old namespace.
        $prefix = 'sa_token.session.account.';
        $this->cache->set($prefix . substr($hash, 0, 64 - strlen($prefix)), 'raw');
        self::assertNull($grouped->get($key));
        self::assertFalse($grouped->exists($key));
        self::assertSame(-2, $grouped->getTimeout($key));
        self::assertTrue($grouped->deleteIfExpired($key));
        self::assertSame('permanent', $this->cache->get($ttl));
    }

    public function testGetNonExistentKey(): void
    {
        $this->assertNull($this->dao->get('nonexistent'));
    }

    public function testOverwriteValue(): void
    {
        $this->dao->set('key1', 'value1');
        $this->dao->set('key1', 'value2');
        $this->assertEquals('value2', $this->dao->get('key1'));
    }

    public function testDelete(): void
    {
        $this->dao->set('key1', 'value1');
        $this->dao->delete('key1');
        $this->assertNull($this->dao->get('key1'));
    }

    public function testDeleteNonExistentKey(): void
    {
        // 不应抛异常
        $this->dao->delete('nonexistent');
        $this->assertNull($this->dao->get('nonexistent'));
    }

    public function testDeleteRejectsCacheThatLeavesExistingCredentialInPlace(): void
    {
        $cache = new class () extends ArrayPsr16Cache {
            public bool $rejectDeletes = false;

            public function delete(string $key): bool
            {
                if ($this->rejectDeletes) {
                    return false;
                }
                return parent::delete($key);
            }
        };
        $dao = new SaTokenDaoPsr16($cache);
        $dao->set('refresh-token', 'still-valid');
        $cache->rejectDeletes = true;

        try {
            $dao->delete('refresh-token');
            self::fail('DAO must report a failed credential deletion');
        } catch (\SaToken\Exception\SaTokenException $exception) {
            self::assertSame('still-valid', $dao->get('refresh-token'));
        }
    }

    public function testCompareAndSetMissingValueToMissingValueSucceedsWhenCacheDeleteReturnsFalse(): void
    {
        $cache = new class () extends ArrayPsr16Cache {
            public function delete(string $key): bool
            {
                if (!$this->has($key)) {
                    return false;
                }
                return parent::delete($key);
            }
        };
        $dao = new SaTokenDaoPsr16($cache);

        self::assertTrue($dao->compareAndSet('empty-cas', null, null));
        self::assertNull($dao->get('empty-cas'));
    }

    public function testCompareAndExpireOnlyRenewsMatchingValue(): void
    {
        $this->dao->set('lock', 'owner-a', 60);

        self::assertFalse($this->dao->compareAndExpire('lock', 'owner-b', 120));
        self::assertLessThanOrEqual(60, $this->dao->getTimeout('lock'));
        self::assertTrue($this->dao->compareAndExpire('lock', 'owner-a', 120));
        self::assertLessThanOrEqual(120, $this->dao->getTimeout('lock'));
    }

    public function testCompareAndExpireNeverShortensAndCanMakeAKeyPermanent(): void
    {
        $this->dao->set('session-index', 'value', 180);

        self::assertTrue($this->dao->compareAndExpire('session-index', 'value', 30));
        self::assertGreaterThan(30, $this->dao->getTimeout('session-index'));
        self::assertTrue($this->dao->compareAndExpire('session-index', 'value', -1));
        self::assertSame(-1, $this->dao->getTimeout('session-index'));
    }

    public function testCompareAndExpireDoesNotReviveKeyThatExpiresDuringTtlRead(): void
    {
        $cache = new ArrayPsr16Cache();
        $dao = new class ($cache) extends SaTokenDaoPsr16 {
            public bool $reportExpired = false;

            public function getTimeout(string $key): int
            {
                return $this->reportExpired ? -2 : parent::getTimeout($key);
            }
        };
        $dao->set('expiring-session-index', 'value', 60);
        $dao->reportExpired = true;

        self::assertFalse($dao->compareAndExpire('expiring-session-index', 'value', 120));

        $dao->reportExpired = false;
        self::assertSame('value', $dao->get('expiring-session-index'));
        self::assertLessThanOrEqual(60, $dao->getTimeout('expiring-session-index'));
    }

    public function testCompareAndUpdateUsesOneSnapshotForValueAndExpiry(): void
    {
        $cache = new class () extends ArrayPsr16Cache {
            public int $reads = 0;

            public function get(string $key, mixed $default = null): mixed
            {
                ++$this->reads;
                return parent::get($key, $default);
            }
        };
        $dao = new SaTokenDaoPsr16($cache);
        $dao->set('session', 'before', 120);
        $cache->reads = 0;

        self::assertTrue($dao->compareAndUpdate('session', 'before', 'after'));
        self::assertSame(1, $cache->reads);
        self::assertSame('after', $dao->get('session'));
        self::assertGreaterThan(0, $dao->getTimeout('session'));
        self::assertLessThanOrEqual(120, $dao->getTimeout('session'));
        self::assertFalse($dao->compareAndUpdate('missing', 'before', 'after'));
    }

    public function testUnavailableTimeoutIsNotReportedAsPermanent(): void
    {
        $cache = new class () extends ArrayPsr16Cache {
            public function get(string $key, mixed $default = null): mixed
            {
                throw new class () extends \InvalidArgumentException implements \Psr\SimpleCache\InvalidArgumentException {};
            }
        };
        $this->expectException(\SaToken\Exception\SaTokenException::class);
        (new SaTokenDaoPsr16($cache))->getTimeout('session');
    }

    public function testCompareAndUpdatePreservesValueAndTtlOnMismatch(): void
    {
        $this->dao->set('session', 'old-record', 60);
        $ttl = $this->dao->getTimeout('session');
        self::assertFalse($this->dao->compareAndUpdate('session', 'stale-record', 'wrong'));
        self::assertSame('old-record', $this->dao->get('session'));
        self::assertTrue($this->dao->compareAndUpdate('session', 'old-record', 'new-record'));
        self::assertSame('new-record', $this->dao->get('session'));
        self::assertLessThanOrEqual($ttl, $this->dao->getTimeout('session'));
    }

    public function testCompareAndUpdateDoesNotMakeEvictedTtlMetadataPermanent(): void
    {
        $key = 'session-ttl-metadata-eviction';
        $this->dao->set($key, 'before', 120);
        $ttl = $this->dao->getTimeout($key);
        $ttlKey = 'sat_ttl_' . substr(hash('sha256', $key), 0, 56);
        $this->cache->set($ttlKey, (string) (time() + 120));
        $this->cache->delete($ttlKey);

        self::assertTrue($this->dao->compareAndUpdate($key, 'before', 'after'));
        self::assertSame('after', $this->dao->get($key));
        self::assertGreaterThan(0, $this->dao->getTimeout($key));
        self::assertLessThanOrEqual($ttl, $this->dao->getTimeout($key));
    }

    public function testUpdateDoesNotMakeEvictedTtlMetadataPermanent(): void
    {
        $key = 'updated-session-ttl-metadata-eviction';
        $this->dao->set($key, 'before', 120);
        $ttl = $this->dao->getTimeout($key);
        $ttlKey = 'sat_ttl_' . substr(hash('sha256', $key), 0, 56);
        $this->cache->set($ttlKey, (string) (time() + 120));
        $this->cache->delete($ttlKey);

        $this->dao->update($key, 'after');

        self::assertSame('after', $this->dao->get($key));
        self::assertGreaterThan(0, $this->dao->getTimeout($key));
        self::assertLessThanOrEqual($ttl, $this->dao->getTimeout($key));
    }

    public function testLegacyValueWithMissingTtlMetadataFailsClosed(): void
    {
        $key = 'legacy-ttl-metadata-eviction';
        $cacheKey = 'sat_' . substr(hash('sha256', $key), 0, 60);
        $ttlKey = 'sat_ttl_' . substr(hash('sha256', $key), 0, 56);
        $this->cache->set($cacheKey, 'legacy-token-value', 120);
        $this->cache->set($ttlKey, (string) (time() + 120), 120);
        $this->cache->delete($ttlKey);

        self::assertNull($this->dao->get($key));
        self::assertFalse($this->dao->exists($key));
        self::assertSame(-2, $this->dao->getTimeout($key));

        $updateKey = 'legacy-update-ttl-metadata-eviction';
        $updateCacheKey = 'sat_' . substr(hash('sha256', $updateKey), 0, 60);
        $updateTtlKey = 'sat_ttl_' . substr(hash('sha256', $updateKey), 0, 56);
        $this->cache->set($updateCacheKey, 'legacy-token-value', 120);
        $this->cache->set($updateTtlKey, (string) (time() + 120), 120);
        $this->cache->delete($updateTtlKey);

        $this->dao->update($updateKey, 'replacement');
        self::assertNull($this->dao->get($updateKey));
    }

    // ======== update ========

    public function testUpdateExistingKey(): void
    {
        $this->dao->set('key1', 'value1');
        $this->dao->update('key1', 'updated');
        $this->assertEquals('updated', $this->dao->get('key1'));
    }

    public function testUpdatePreservesExactEmbeddedExpiry(): void
    {
        $key = 'session';
        $primary = 'sat_' . substr(hash('sha256', $key), 0, 60);
        $expiresAt = time() + 60;
        $prefix = "\0sa-token-psr16:v1\n";
        $this->cache->set($primary, $prefix . '{"value":"MQ==","expiresAt":' . $expiresAt . '}');

        $this->dao->update($key, '2');

        self::assertSame($prefix . '{"value":"Mg==","expiresAt":' . $expiresAt . '}', $this->cache->get($primary));
        self::assertSame('2', $this->dao->get($key));
    }

    public function testLegacySidecarIsNeededOnlyUntilTheFirstSuccessfulUpdate(): void
    {
        foreach (['permanent', (string) (time() + 120)] as $expiry) {
            $key = 'legacy-' . $expiry;
            $hash = hash('sha256', $key);
            $ttl = 'sat_ttl_' . substr($hash, 0, 56);
            $this->cache->set('sat_' . substr($hash, 0, 60), 'original');
            $this->cache->set($ttl, $expiry);

            self::assertTrue($this->dao->compareAndUpdate($key, 'original', 'updated'));
            $this->cache->delete($ttl);
            self::assertSame('updated', $this->dao->get($key));
            if ($expiry === 'permanent') {
                self::assertSame(-1, $this->dao->getTimeout($key));
            } else {
                self::assertGreaterThan(0, $this->dao->getTimeout($key));
                self::assertLessThanOrEqual(120, $this->dao->getTimeout($key));
            }
        }
    }

    public function testExpiredRecordsCannotBeRenewedByUpdateOrExpire(): void
    {
        $key = 'expired';
        $hash = hash('sha256', $key);
        $primary = 'sat_' . substr($hash, 0, 60);
        $ttl = 'sat_ttl_' . substr($hash, 0, 56);
        $expired = "\0sa-token-psr16:v1\n" . '{"value":"MQ==","expiresAt":1}';
        foreach ([['1', '1'], ['1', 'invalid'], [$expired, 'permanent']] as [$raw, $metadata]) {
            $this->cache->set($primary, $raw);
            $this->cache->set($ttl, $metadata);
            self::assertNull($this->dao->get($key));
            self::assertFalse($this->dao->compareAndUpdate($key, '1', '2'));
            $this->dao->expire($key, 120);
            $this->dao->update($key, '3');
            self::assertSame(-2, $this->dao->getTimeout($key));
            self::assertFalse($this->cache->has($primary));
            self::assertFalse($this->cache->has($ttl));
        }
    }

    public function testCorruptExpiryMetadataDoesNotOverrideEmbeddedExpiry(): void
    {
        $key = 'corrupt-ttl';
        $this->dao->set($key, 'value', 60);
        $ttlKey = 'sat_ttl_' . substr(hash('sha256', $key), 0, 56);
        $this->cache->set($ttlKey, 'not-an-expiry');

        self::assertSame('value', $this->dao->get($key));
        self::assertTrue($this->dao->exists($key));
        self::assertGreaterThan(0, $this->dao->getTimeout($key));
    }

    public function testUpdateNonExistentKey(): void
    {
        $this->dao->update('key1', 'value');
        $this->assertNull($this->dao->get('key1'));
    }

    // ======== exists ========

    public function testExists(): void
    {
        $this->assertFalse($this->dao->exists('key1'));
        $this->dao->set('key1', 'value1');
        $this->assertTrue($this->dao->exists('key1'));
    }

    // ======== getTimeout ========

    public function testGetTimeoutNonExistent(): void
    {
        $this->assertEquals(-2, $this->dao->getTimeout('nonexistent'));
    }

    public function testGetTimeoutExistingKey(): void
    {
        $this->dao->set('key1', 'value1');
        $this->assertEquals(-1, $this->dao->getTimeout('key1'));
    }

    public function testTtlIsPreservedAcrossAdapterInstances(): void
    {
        $this->dao->set('shared-counter', '1', 120);
        $secondDao = new SaTokenDaoPsr16($this->cache);
        $remaining = $secondDao->getTimeout('shared-counter');

        $this->assertGreaterThan(0, $remaining);
        $this->assertLessThanOrEqual(120, $remaining);

        $this->assertSame(2, $secondDao->increment('shared-counter', 1, 120));
        $thirdDao = new SaTokenDaoPsr16($this->cache);
        $remainingAfterIncrement = $thirdDao->getTimeout('shared-counter');
        $this->assertGreaterThan(0, $remainingAfterIncrement);
        $this->assertLessThanOrEqual($remaining, $remainingAfterIncrement);
    }

    public function testExpiredSharedCounterStartsAgainWithNewTtl(): void
    {
        $this->dao->set('expired-counter', '8', 1);
        sleep(2);
        $secondDao = new SaTokenDaoPsr16($this->cache);

        $this->assertSame(1, $secondDao->increment('expired-counter', 1, 60));
        $this->assertGreaterThan(0, $secondDao->getTimeout('expired-counter'));
    }

    public function testIncrementWithZeroTimeoutCreatesPermanentCounter(): void
    {
        self::assertSame(1, $this->dao->increment('permanent-counter', 1, 0));
        self::assertSame(-1, $this->dao->getTimeout('permanent-counter'));
    }

    // ======== expire ========

    public function testExpireExistingKey(): void
    {
        $this->dao->set('key1', 'value1');
        $this->dao->expire('key1', 3600);

        // 值仍然存在
        $this->assertEquals('value1', $this->dao->get('key1'));
    }

    public function testExpireNonExistentKey(): void
    {
        // 不应抛异常，也不应创建新 key
        $this->dao->expire('nonexistent', 3600);
        $this->assertNull($this->dao->get('nonexistent'));
    }

    // ======== getAndExpire ========

    public function testGetAndExpire(): void
    {
        $this->dao->set('key1', 'value1');
        $value = $this->dao->getAndExpire('key1', 7200);

        $this->assertEquals('value1', $value);
        $this->assertEquals('value1', $this->dao->get('key1'));
    }

    public function testGetAndExpireNonExistent(): void
    {
        $value = $this->dao->getAndExpire('nonexistent', 3600);
        $this->assertNull($value);
    }

    // ======== size ========

    public function testSizeReturnsUnsupported(): void
    {
        // PSR-16 不支持 size，返回 -1
        $this->assertEquals(-1, $this->dao->size());
    }

    // ======== set with timeout ========

    public function testSetWithTimeout(): void
    {
        $this->dao->set('key1', 'value1', 3600);
        $this->assertEquals('value1', $this->dao->get('key1'));
        $this->assertTrue($this->dao->exists('key1'));
    }

    public function testAtomicOperationsAreSerializedAcrossProcesses(): void
    {
        if (!function_exists('pcntl_fork')) {
            $this->markTestSkipped('pcntl is required for the multi-process lock test');
        }
        class_exists(ArrayPsr16Cache::class);

        $root = sys_get_temp_dir() . '/sa-token-psr16-test-' . bin2hex(random_bytes(8));
        $cacheDir = $root . '/cache';
        $lockDir = $root . '/locks';
        $resultDir = $root . '/results';
        mkdir($resultDir, 0700, true);

        try {
            $dao = new SaTokenDaoPsr16(new SharedFilePsr16Cache($cacheDir, 50000), $lockDir);
            $dao->set('one-time-token', 'payload');

            $runTwoProcesses = function (string $operation) use ($cacheDir, $lockDir, $resultDir): array {
                $pids = [];
                for ($index = 0; $index < 2; $index++) {
                    $pid = pcntl_fork();
                    if ($pid === -1) {
                        $this->fail('Could not fork worker process');
                    }
                    if ($pid === 0) {
                        $childDao = new SaTokenDaoPsr16(new SharedFilePsr16Cache($cacheDir, 50000), $lockDir);
                        $result = $operation === 'consume'
                            ? ($childDao->getAndDelete('one-time-token') === 'payload' ? 'consumed' : 'empty')
                            : ($childDao->setIfNotExists('single-claim', 'winner', 60) ? 'won' : 'lost');
                        file_put_contents($resultDir . '/' . $operation . '-' . $index, $result);
                        exit(0);
                    }
                    $pids[] = $pid;
                }

                foreach ($pids as $pid) {
                    $status = 0;
                    $waitedPid = pcntl_waitpid($pid, $status);
                    $this->assertSame($pid, $waitedPid);
                }
                return [
                    file_get_contents($resultDir . '/' . $operation . '-0'),
                    file_get_contents($resultDir . '/' . $operation . '-1'),
                ];
            };

            $consumeResults = $runTwoProcesses('consume');
            $this->assertSame(1, count(array_filter($consumeResults, static fn ($value): bool => $value === 'consumed')));
            $this->assertSame(1, count(array_filter($consumeResults, static fn ($value): bool => $value === 'empty')));

            $claimResults = $runTwoProcesses('claim');
            $this->assertSame(1, count(array_filter($claimResults, static fn ($value): bool => $value === 'won')));
            $this->assertSame(1, count(array_filter($claimResults, static fn ($value): bool => $value === 'lost')));
        } finally {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::CHILD_FIRST
            );
            foreach ($iterator as $item) {
                if (!$item instanceof \SplFileInfo) {
                    continue;
                }
                $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
            }
            @rmdir($root);
        }
    }

    // ======== 特殊值 ========

    public function testEmptyValue(): void
    {
        $this->dao->set('key1', '');
        // 空字符串被 get 返回为空字符串
        $this->assertEquals('', $this->dao->get('key1'));
    }

    public function testBinaryValueRoundTrip(): void
    {
        $value = random_bytes(32) . "\0\xff";
        $this->dao->set('binary-value', $value, 60);

        self::assertSame($value, $this->dao->get('binary-value'));
    }

    public function testJsonValue(): void
    {
        $json = '{"name":"test","age":30}';
        $this->dao->set('key1', $json);
        $this->assertEquals($json, $this->dao->get('key1'));
    }
}
