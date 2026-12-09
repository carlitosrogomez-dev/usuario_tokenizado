<?php

namespace Tests\Feature;

use App\Models\Token;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Hash;
use Tests\TestCase;

class UserApiTest extends TestCase
{
    use RefreshDatabase;

    public function test_create_user_hashes_password_and_returns_unified_response(): void
    {
        $response = $this->postJson('/api/users', [
            'name' => 'Carlos',
            'email' => 'carlos@example.com',
            'password' => 'secret123',
        ]);

        $response->assertStatus(201)
            ->assertJsonStructure(['success', 'message', 'data' => ['id', 'name', 'email']])
            ->assertJson([
                'success' => true,
                'data' => [
                    'name' => 'Carlos',
                    'email' => 'carlos@example.com',
                ],
            ]);

        $user = User::where('email', 'carlos@example.com')->firstOrFail();
        $this->assertNotSame('secret123', $user->password);
        $this->assertTrue(Hash::check('secret123', $user->password));
    }

    public function test_create_user_validation_error_returns_unified_failure(): void
    {
        $response = $this->postJson('/api/users', [
            'name' => 'Carlos',
            'email' => 'not-an-email',
            'password' => 'short',
        ]);

        $response->assertStatus(422)
            ->assertJsonStructure(['success', 'message', 'data'])
            ->assertJson([
                'success' => false,
                'data' => null,
            ]);
    }

    public function test_login_generates_token_and_replaces_previous_token(): void
    {
        $user = User::factory()->create([
            'email' => 'carlos@example.com',
            'password' => Hash::make('secret123'),
        ]);

        $firstLogin = $this->postJson('/api/login', [
            'email' => 'carlos@example.com',
            'password' => 'secret123',
        ]);

        $firstLogin->assertStatus(200)
            ->assertJsonStructure(['success', 'message', 'data'])
            ->assertJson(['success' => true]);

        $firstToken = $firstLogin->json('data');
        $this->assertNotEmpty($firstToken);
        $this->assertDatabaseHas('tokens', [
            'user_id' => $user->id,
            'token' => $firstToken,
        ]);

        $secondLogin = $this->postJson('/api/login', [
            'email' => 'carlos@example.com',
            'password' => 'secret123',
        ]);

        $secondLogin->assertStatus(200)->assertJson(['success' => true]);
        $secondToken = $secondLogin->json('data');

        $this->assertNotSame($firstToken, $secondToken);
        $this->assertDatabaseMissing('tokens', ['token' => $firstToken]);
        $this->assertDatabaseHas('tokens', [
            'user_id' => $user->id,
            'token' => $secondToken,
        ]);
        $this->assertSame(1, Token::where('user_id', $user->id)->count());
    }

    public function test_login_with_invalid_credentials_returns_unified_failure(): void
    {
        User::factory()->create([
            'email' => 'carlos@example.com',
            'password' => Hash::make('secret123'),
        ]);

        $response = $this->postJson('/api/login', [
            'email' => 'carlos@example.com',
            'password' => 'wrongpass',
        ]);

        $response->assertStatus(401)
            ->assertJsonStructure(['success', 'message', 'data'])
            ->assertJson([
                'success' => false,
                'data' => null,
            ]);
    }

    public function test_index_returns_at_most_first_ten_users(): void
    {
        User::factory()->count(15)->create();

        $response = $this->getJson('/api/users');

        $response->assertStatus(200)
            ->assertJsonStructure(['success', 'message', 'data'])
            ->assertJson(['success' => true]);

        $users = $response->json('data');
        $this->assertCount(10, $users);
        $this->assertSame(range(1, 10), array_column($users, 'id'));
    }

    public function test_update_name_with_valid_token_updates_user(): void
    {
        $user = User::factory()->create([
            'name' => 'Original Name',
            'email' => 'carlos@example.com',
            'password' => Hash::make('secret123'),
        ]);

        $loginResponse = $this->postJson('/api/login', [
            'email' => 'carlos@example.com',
            'password' => 'secret123',
        ]);

        $token = $loginResponse->json('data');

        $response = $this->putJson('/api/users/name', [
            'token' => $token,
            'name' => 'Updated Name',
        ]);

        $response->assertStatus(200)
            ->assertJsonStructure(['success', 'message', 'data'])
            ->assertJson([
                'success' => true,
                'data' => [
                    'id' => $user->id,
                    'name' => 'Updated Name',
                ],
            ]);

        $this->assertDatabaseHas('users', [
            'id' => $user->id,
            'name' => 'Updated Name',
        ]);
    }

    public function test_update_name_with_invalid_token_returns_unified_failure(): void
    {
        $response = $this->putJson('/api/users/name', [
            'token' => 'non-existent-token',
            'name' => 'Updated Name',
        ]);

        $response->assertStatus(401)
            ->assertJsonStructure(['success', 'message', 'data'])
            ->assertJson([
                'success' => false,
                'data' => null,
            ]);
    }
}
