<?php

declare(strict_types=1);

/**
 * @author    Joffrey Demetz <joffrey.demetz@gmail.com>
 * @license   MIT License; <https://opensource.org/licenses/MIT>
 */

namespace JDZ\Authentication;

/**
 * The outcome of an authentication. ACCOUNT_LOCKED is never returned by this package's
 * connectors (there is no attempt counting): it is there for connectors of your own.
 */
enum AuthStatusEnum: int
{
    case FAILURE = 0;
    case SUCCESS = 1;
    case EMPTY_IDENTIFIER = 2;
    case EMPTY_PASSWORD = 3;
    case USER_NOT_FOUND = 4;
    case INVALID_PASSWORD = 5;
    case USER_BANNED = 6;
    case USER_NOT_CONFIRMED = 7;
    case ACCOUNT_LOCKED = 8;

    /** The message shown for this status; USER_NOT_FOUND and INVALID_PASSWORD share one, so a visitor cannot tell which. */
    public function message(): string
    {
        return match ($this) {
            self::FAILURE => 'Authentication failed',
            self::SUCCESS => 'Authentication successful',
            self::EMPTY_IDENTIFIER => 'Please enter your email or username',
            self::EMPTY_PASSWORD => 'Please enter your password',
            // the same words: a visitor must not learn whether the account exists
            self::USER_NOT_FOUND, self::INVALID_PASSWORD => 'Invalid credentials',
            self::USER_BANNED => 'Your account has been suspended',
            self::USER_NOT_CONFIRMED => 'Please confirm your email address',
            self::ACCOUNT_LOCKED => 'Account temporarily locked due to too many failed attempts',
        };
    }

    /** Whether this is SUCCESS. */
    public function isSuccess(): bool
    {
        return $this === self::SUCCESS;
    }
}
