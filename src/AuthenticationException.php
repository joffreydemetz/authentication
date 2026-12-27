<?php

declare(strict_types=1);

/**
 * @author    Joffrey Demetz <joffrey.demetz@gmail.com>
 * @license   MIT License; <https://opensource.org/licenses/MIT>
 */

namespace JDZ\Authentication;

/**
 * A failed authentication as an exception, for code that throws on failure; this
 * package itself returns results and never throws it.
 */
class AuthenticationException extends \Exception
{
    protected AuthStatusEnum $status;

    /**
     * @param  AuthStatusEnum  $status   The failure status
     * @param  string          $message  Empty: the status message
     * @param  int             $code     0: the status value
     */
    public function __construct(
        AuthStatusEnum $status,
        string $message = '',
        int $code = 0,
        ?\Throwable $previous = null,
    ) {
        $this->status = $status;
        // an empty message falls back to the status one ("0" is a message)
        parent::__construct('' !== $message ? $message : $status->message(), $code ?: $status->value, $previous);
    }

    /** The status the exception was raised for. */
    public function getStatus(): AuthStatusEnum
    {
        return $this->status;
    }

    /** An exception with the status message and code. */
    public static function fromStatus(AuthStatusEnum $status): static
    {
        return new static($status);
    }
}
