<?php

declare(strict_types=1);

/**
 * @author    Joffrey Demetz <joffrey.demetz@gmail.com>
 * @license   MIT License; <https://opensource.org/licenses/MIT>
 */

namespace JDZ\Authentication\Tests\Connector;

use JDZ\Authentication\AuthStatusEnum;
use JDZ\Authentication\Connector\ArrayConnector;
use JDZ\Authentication\Contract\PasswordHasherInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class ArrayConnectorTest extends TestCase
{
    /** @var list<array{string, string}> the recording hasher's verify() calls: (plain, hashed) */
    private array $verified = [];

    /**
     * A fake hasher: hash(p) is "hashed:p", and verify() only accepts the (plain, hashed) argument order.
     */
    private function createPasswordHasher(): PasswordHasherInterface
    {
        $hasher = $this->createStub(PasswordHasherInterface::class);
        $hasher->method('hash')->willReturnCallback(static fn(string $plain): string => 'hashed:' . $plain);
        $hasher->method('verify')->willReturnCallback(
            static fn(string $plain, string $hashed): bool => $hashed === 'hashed:' . $plain,
        );

        return $hasher;
    }

    /**
     * A hasher that records its verify() calls and answers $verifies to every one of them.
     */
    private function createRecordingHasher(bool $verifies): PasswordHasherInterface
    {
        $hasher = $this->createStub(PasswordHasherInterface::class);
        $hasher->method('verify')->willReturnCallback(
            function (string $plain, string $hashed) use ($verifies): bool {
                $this->verified[] = [$plain, $hashed];
                return $verifies;
            },
        );

        return $hasher;
    }

    #[DataProvider('supportedCredentials')]
    public function testSupports(array $credentials, bool $supported): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher());

        $this->assertSame($supported, $connector->supports($credentials));
    }

    public static function supportedCredentials(): array
    {
        return [
            'identifier and password' => [['identifier' => 'test', 'password' => 'pass'], true],
            'empty strings still count' => [['identifier' => '', 'password' => ''], true],
            'no identifier' => [['password' => 'pass'], false],
            'no password' => [['identifier' => 'test'], false],
            'null identifier' => [['identifier' => null, 'password' => 'pass'], false],
            'null password' => [['identifier' => 'test', 'password' => null], false],
            'an email key is not an identifier' => [['email' => 'test', 'password' => 'pass'], false],
        ];
    }

    public function testAddUserAndAuthenticateSuccess(): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher());
        $connector->addUser('admin', 'secret', 1, [
            'email' => 'admin@example.com',
            'firstname' => 'Admin',
            'lastname' => 'User',
        ]);

        $result = $connector->authenticate([
            'identifier' => 'admin',
            'password' => 'secret',
        ]);

        $this->assertSame([
            'status' => 1,
            'message' => 'Authentication successful',
            'user_id' => 1,
            'identifier' => '',
            'email' => 'admin@example.com',
            'username' => '',
            'firstname' => 'Admin',
            'lastname' => 'User',
            'fullname' => 'Admin User',
            'type' => 'array',
            'data' => [],
        ], $result->toArray());
    }

    public function testAuthenticateReturnsUserNotFound(): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher());

        $result = $connector->authenticate([
            'identifier' => 'nonexistent',
            'password' => 'pass',
        ]);

        $this->assertFalse($result->isSuccess());
        $this->assertSame(AuthStatusEnum::USER_NOT_FOUND, $result->getStatus());
        $this->assertSame('array', $result->getType());
    }

    /**
     * An unknown user goes through the same hasher verification as a known one, against a
     * hash the connector stores (so in the hasher's own format and cost: a hasher of another
     * algorithm is never handed a bcrypt hash it may not read), so the response time does
     * not tell whether the account exists; the outcome of that check is thrown away.
     */
    #[DataProvider('dummyVerifications')]
    public function testAnUnknownUserStillCostsAPasswordVerification(bool $verifies): void
    {
        $connector = new ArrayConnector($this->createRecordingHasher($verifies), [
            'admin' => ['id' => 1, 'password' => 'argon:admin'],
            'editor' => ['id' => 2, 'password' => 'argon:editor'],
        ]);

        $first = $connector->authenticate(['identifier' => 'nobody', 'password' => 'secret']);
        $second = $connector->authenticate(['identifier' => 'somebody-else', 'password' => 'other']);

        $this->assertSame(AuthStatusEnum::USER_NOT_FOUND, $first->getStatus());
        $this->assertSame(AuthStatusEnum::USER_NOT_FOUND, $second->getStatus());
        $this->assertSame([['secret', 'argon:admin'], ['other', 'argon:admin']], $this->verified);
    }

    /**
     * With no user at all there is no account to hide: the fixed bcrypt hash is used.
     */
    public function testWithoutUsersTheDummyCheckRunsAgainstTheFixedHash(): void
    {
        $connector = new ArrayConnector($this->createRecordingHasher(false));

        $result = $connector->authenticate(['identifier' => 'nobody', 'password' => 'secret']);

        $this->assertSame(AuthStatusEnum::USER_NOT_FOUND, $result->getStatus());
        $this->assertSame('secret', $this->verified[0][0] ?? null);
        $this->assertSame(
            ['algo' => '2y', 'algoName' => 'bcrypt', 'options' => ['cost' => 12]],
            password_get_info($this->verified[0][1] ?? ''),
        );
    }

    /**
     * Users given to the constructor are taken as they are: an id given as a numeric string
     * is read as an int, any other text as it is, a missing one as no id, a missing password
     * as one nothing matches — never a TypeError or an "Undefined array key" warning at login.
     */
    #[DataProvider('preloadedShapes')]
    public function testPreloadedUsersOfAnyShapeAreNotAnError(array $user, string $password, AuthStatusEnum $status, int|string|null $id): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher(), ['admin' => $user], true);

        $result = $connector->authenticate(['identifier' => 'admin', 'password' => $password]);

        $this->assertSame([$status, $id], [$result->getStatus(), $result->getUserId()]);
    }

    public static function preloadedShapes(): array
    {
        return [
            'an id given as a string' => [['id' => '7', 'password' => 'secret'], 'secret', AuthStatusEnum::SUCCESS, 7],
            'no id' => [['password' => 'secret'], 'secret', AuthStatusEnum::SUCCESS, null],
            'a UUID' => [['id' => '7f3e9d55-0a1b', 'password' => 'secret'], 'secret', AuthStatusEnum::SUCCESS, '7f3e9d55-0a1b'],
            'an id of another type' => [['id' => ['7'], 'password' => 'secret'], 'secret', AuthStatusEnum::SUCCESS, null],
            'no password' => [['id' => 7], 'secret', AuthStatusEnum::INVALID_PASSWORD, null],
        ];
    }

    /**
     * Display data of another scalar type is read as text (it was a TypeError after a
     * correct password).
     */
    public function testNonStringUserDataIsReadAsText(): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher(), [
            'admin' => ['id' => 1, 'password' => 'secret', 'firstname' => 0, 'lastname' => 1.5, 'email' => 42],
        ], true);

        $result = $connector->authenticate(['identifier' => 'admin', 'password' => 'secret']);

        $this->assertSame(['0', '1.5', '42'], [$result->getFirstname(), $result->getLastname(), $result->getEmail()]);
    }

    public function testAddUserTakesAStringId(): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher(), [], true);
        $connector->addUser('admin', 'secret', '7f3e9d55-0a1b');

        $this->assertSame('7f3e9d55-0a1b', $connector->authenticate(['identifier' => 'admin', 'password' => 'secret'])->getUserId());
    }

    /** Called without going through Authentication: missing credentials are an unknown user, as in the other connectors. */
    public function testMissingCredentialsAreAnUnknownUser(): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher(), ['admin' => ['id' => 1, 'password' => 'secret']], true);

        $this->assertSame(AuthStatusEnum::USER_NOT_FOUND, $connector->authenticate([])->getStatus());
    }

    public static function dummyVerifications(): array
    {
        return [
            'the dummy check fails' => [false],
            'even a dummy check that passes' => [true],
        ];
    }

    public function testAuthenticateReturnsInvalidPassword(): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher());
        $connector->addUser('admin', 'secret', 1);

        $result = $connector->authenticate([
            'identifier' => 'admin',
            'password' => 'wrongpass',
        ]);

        $this->assertFalse($result->isSuccess());
        $this->assertSame(AuthStatusEnum::INVALID_PASSWORD, $result->getStatus());
        $this->assertSame('array', $result->getType());
    }

    public function testAddUserStoresTheHashAndVerifiesAgainstIt(): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher());
        $connector->addUser('admin', 'secret', 1);

        // the stored value is "hashed:secret": sending it back is not the password
        $replayed = $connector->authenticate(['identifier' => 'admin', 'password' => 'hashed:secret']);
        $genuine = $connector->authenticate(['identifier' => 'admin', 'password' => 'secret']);

        $this->assertSame(AuthStatusEnum::INVALID_PASSWORD, $replayed->getStatus());
        $this->assertTrue($genuine->isSuccess());
    }

    public function testPreloadedUsersAreVerifiedThroughTheHasher(): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher(), [
            'admin' => ['id' => 3, 'password' => 'hashed:secret'],
        ]);

        $genuine = $connector->authenticate(['identifier' => 'admin', 'password' => 'secret']);
        $replayed = $connector->authenticate(['identifier' => 'admin', 'password' => 'hashed:secret']);

        $this->assertTrue($genuine->isSuccess());
        $this->assertSame(3, $genuine->getUserId());
        $this->assertSame(AuthStatusEnum::INVALID_PASSWORD, $replayed->getStatus());
    }

    public function testPlainPasswordsModeNeverCallsTheHasher(): void
    {
        $hasher = $this->createMock(PasswordHasherInterface::class);
        $hasher->expects($this->never())->method('hash');
        $hasher->expects($this->never())->method('verify');

        $connector = new ArrayConnector($hasher, [], true);
        $connector->addUser('admin', 'plain123', 1);

        $this->assertTrue($connector->authenticate(['identifier' => 'admin', 'password' => 'plain123'])->isSuccess());
        $this->assertSame(
            AuthStatusEnum::USER_NOT_FOUND,
            $connector->authenticate(['identifier' => 'nobody', 'password' => 'plain123'])->getStatus(),
        );
    }

    public function testPlainPasswordsMode(): void
    {
        $hasher = $this->createPasswordHasher();
        $connector = new ArrayConnector($hasher, [], true);
        $connector->addUser('admin', 'plain123', 1);

        $result = $connector->authenticate([
            'identifier' => 'admin',
            'password' => 'plain123',
        ]);

        $this->assertTrue($result->isSuccess());
    }

    public function testPlainPasswordsModeFailsWithWrongPassword(): void
    {
        $hasher = $this->createPasswordHasher();
        $connector = new ArrayConnector($hasher, [], true);
        $connector->addUser('admin', 'plain123', 1);

        $result = $connector->authenticate([
            'identifier' => 'admin',
            'password' => 'wrong',
        ]);

        $this->assertFalse($result->isSuccess());
        $this->assertSame(AuthStatusEnum::INVALID_PASSWORD, $result->getStatus());
    }

    public function testConstructorWithPreloadedUsers(): void
    {
        $users = [
            'user1' => [
                'id' => 1,
                'password' => 'plainpass1',
            ],
            'user2' => [
                'id' => 2,
                'password' => 'plainpass2',
            ],
        ];

        $connector = new ArrayConnector($this->createPasswordHasher(), $users, true);

        $result1 = $connector->authenticate(['identifier' => 'user1', 'password' => 'plainpass1']);
        $result2 = $connector->authenticate(['identifier' => 'user2', 'password' => 'plainpass2']);

        $this->assertTrue($result1->isSuccess());
        $this->assertSame(1, $result1->getUserId());
        $this->assertTrue($result2->isSuccess());
        $this->assertSame(2, $result2->getUserId());
    }

    public function testEmailDefaultsToIdentifier(): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher(), [], true);
        $connector->addUser('admin@test.com', 'pass', 1);

        $result = $connector->authenticate([
            'identifier' => 'admin@test.com',
            'password' => 'pass',
        ]);

        $this->assertTrue($result->isSuccess());
        $this->assertSame('admin@test.com', $result->getEmail());
    }

    public function testAddUserDataCannotOverrideTheIdOrThePassword(): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher());
        $connector->addUser('admin', 'secret', 1, [
            'id' => 99,
            'password' => 'hashed:other',
            'email' => 'admin@example.com',
        ]);

        $genuine = $connector->authenticate(['identifier' => 'admin', 'password' => 'secret']);
        $fromData = $connector->authenticate(['identifier' => 'admin', 'password' => 'other']);

        $this->assertSame(1, $genuine->getUserId());
        $this->assertSame('admin@example.com', $genuine->getEmail());
        $this->assertSame(AuthStatusEnum::INVALID_PASSWORD, $fromData->getStatus());
    }

    public function testAddUserReplacesAnExistingIdentifier(): void
    {
        $connector = new ArrayConnector($this->createPasswordHasher());
        $connector->addUser('admin', 'old', 1);
        $connector->addUser('admin', 'new', 2);

        $old = $connector->authenticate(['identifier' => 'admin', 'password' => 'old']);
        $new = $connector->authenticate(['identifier' => 'admin', 'password' => 'new']);

        $this->assertSame(AuthStatusEnum::INVALID_PASSWORD, $old->getStatus());
        $this->assertSame(2, $new->getUserId());
    }
}
