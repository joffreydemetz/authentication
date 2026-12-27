<?php

declare(strict_types=1);

/**
 * @author    Joffrey Demetz <joffrey.demetz@gmail.com>
 * @license   MIT License; <https://opensource.org/licenses/MIT>
 */

namespace JDZ\Authentication;

/**
 * The outcome of an authentication, with what the connector knows of the user.
 */
class AuthenticationResult
{
    protected AuthStatusEnum $status;
    protected ?int $userId = null;
    protected string $identifier = '';
    protected string $email = '';
    protected string $firstname = '';
    protected string $lastname = '';
    protected string $username = '';
    protected string $type = '';
    protected string $message = '';
    protected array $data = [];

    /** A result with this status (FAILURE by default) and nothing else set. */
    public function __construct(AuthStatusEnum $status = AuthStatusEnum::FAILURE)
    {
        $this->status = $status;
    }

    /** A SUCCESS result for this user id. */
    public static function success(?int $userId = null): static
    {
        $result = new static(AuthStatusEnum::SUCCESS);
        $result->userId = $userId;
        return $result;
    }

    /** A failure result; an empty $message falls back to the status message. */
    public static function failure(AuthStatusEnum $status, string $message = ''): static
    {
        $result = new static($status);
        $result->message = $message;
        return $result;
    }

    /** Whether the status is SUCCESS. */
    public function isSuccess(): bool
    {
        return $this->status === AuthStatusEnum::SUCCESS;
    }

    /** The outcome. */
    public function getStatus(): AuthStatusEnum
    {
        return $this->status;
    }

    /** Replace the outcome. */
    public function setStatus(AuthStatusEnum $status): static
    {
        $this->status = $status;
        return $this;
    }

    /** The user's id, when the connector knows one. */
    public function getUserId(): ?int
    {
        return $this->userId;
    }

    /** Set the user's id. */
    public function setUserId(?int $userId): static
    {
        $this->userId = $userId;
        return $this;
    }

    /** The identifier the user signed in with (set by Authentication on success). */
    public function getIdentifier(): string
    {
        return $this->identifier;
    }

    /** Set the identifier the user signed in with. */
    public function setIdentifier(string $identifier): static
    {
        $this->identifier = $identifier;
        return $this;
    }

    /** The user's email ('' when unknown). */
    public function getEmail(): string
    {
        return $this->email;
    }

    /** Set the user's email. */
    public function setEmail(string $email): static
    {
        $this->email = $email;
        return $this;
    }

    /** The user's first name ('' when unknown). */
    public function getFirstname(): string
    {
        return $this->firstname;
    }

    /** Set the user's first name. */
    public function setFirstname(string $firstname): static
    {
        $this->firstname = $firstname;
        return $this;
    }

    /** The user's last name ('' when unknown). */
    public function getLastname(): string
    {
        return $this->lastname;
    }

    /** Set the user's last name. */
    public function setLastname(string $lastname): static
    {
        $this->lastname = $lastname;
        return $this;
    }

    /** The user's username ('' when unknown). */
    public function getUsername(): string
    {
        return $this->username;
    }

    /** Set the user's username. */
    public function setUsername(string $username): static
    {
        $this->username = $username;
        return $this;
    }

    /** First and last name, else the email, else the identifier. */
    public function getFullname(): string
    {
        // a name "0" is a name: only empty parts are left out
        $fullname = implode(' ', array_filter([$this->firstname, $this->lastname], fn($part) => '' !== (string) $part));
        return '' !== $fullname ? $fullname : ($this->email ?: $this->identifier);
    }

    /** The name of the connector that built the result ('basic', 'array', 'database'…). */
    public function getType(): string
    {
        return $this->type;
    }

    /** Set the connector name. */
    public function setType(string $type): static
    {
        $this->type = $type;
        return $this;
    }

    /** The message set, else the status message. */
    public function getMessage(): string
    {
        return '' !== $this->message ? $this->message : $this->status->message();
    }

    /** Set the message ('' falls back to the status message). */
    public function setMessage(string $message): static
    {
        $this->message = $message;
        return $this;
    }

    /**
     * Custom data a connector attached.
     *
     * @return array<string,mixed>
     */
    public function getData(): array
    {
        return $this->data;
    }

    /**
     * Replace the custom data.
     *
     * @param array<string,mixed> $data
     */
    public function setData(array $data): static
    {
        $this->data = $data;
        return $this;
    }

    /** Set one custom data entry. */
    public function set(string $key, mixed $value): static
    {
        $this->data[$key] = $value;
        return $this;
    }

    /** One custom data entry, or $default. */
    public function get(string $key, mixed $default = null): mixed
    {
        return $this->data[$key] ?? $default;
    }

    /**
     * The result as an array (status value, message, user fields, fullname, type, data).
     *
     * @return array<string,mixed>
     */
    public function toArray(): array
    {
        return [
            'status' => $this->status->value,
            'message' => $this->getMessage(),
            'user_id' => $this->userId,
            'identifier' => $this->identifier,
            'email' => $this->email,
            'username' => $this->username,
            'firstname' => $this->firstname,
            'lastname' => $this->lastname,
            'fullname' => $this->getFullname(),
            'type' => $this->type,
            'data' => $this->data,
        ];
    }
}
