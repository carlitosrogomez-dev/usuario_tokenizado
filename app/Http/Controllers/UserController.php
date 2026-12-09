<?php

namespace App\Http\Controllers;

use App\Models\Token;
use App\Models\User;
use Exception;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;

class UserController extends Controller
{
    /**
     * Unified JSON API response helper.
     */
    private function apiResponse(bool $success, string $message, mixed $data = null, int $status = 200): JsonResponse
    {
        return response()->json([
            'success' => $success,
            'message' => $message,
            'data' => $data,
        ], $status);
    }

    /**
     * Obtener una lista de los 10 primeros usuarios.
     */
    public function index(): JsonResponse
    {
        try {
            $users = User::orderBy('id', 'asc')->limit(10)->get();

            return $this->apiResponse(
                true,
                'Lista de los 10 primeros usuarios obtenida correctamente.',
                $users
            );
        } catch (Exception $exception) {
            return $this->apiResponse(false, $exception->getMessage(), null, 500);
        }
    }

    /**
     * Crear usuario hasheando la contraseña.
     */
    public function create(Request $request): JsonResponse
    {
        try {
            $data = $request->validate([
                'name' => ['required', 'string', 'max:255'],
                'email' => ['required', 'email', 'max:255', 'unique:users,email'],
                'password' => ['required', 'string', 'min:8'],
            ]);

            $user = User::create([
                'name' => $data['name'],
                'email' => $data['email'],
                'password' => Hash::make($data['password']),
            ]);

            return $this->apiResponse(
                true,
                'Usuario creado correctamente.',
                $user,
                201
            );
        } catch (ValidationException $exception) {
            return $this->apiResponse(false, $exception->getMessage(), null, 422);
        } catch (Exception $exception) {
            return $this->apiResponse(false, $exception->getMessage(), null, 500);
        }
    }

    /**
     * Iniciar sesión generando y devolviendo un token de sesión.
     */
    public function login(Request $request): JsonResponse
    {
        try {
            $data = $request->validate([
                'email' => ['required', 'email', 'max:255'],
                'password' => ['required', 'string', 'min:8'],
            ]);

            $user = User::where('email', $data['email'])->first();

            if (! $user || ! Hash::check($data['password'], $user->password)) {
                return $this->apiResponse(
                    false,
                    'Credenciales incorrectas.',
                    null,
                    401
                );
            }

            $oldToken = Token::where('user_id', $user->id)->first();
            if ($oldToken) {
                $oldToken->delete();
            }

            $token = hash('sha256', Str::random(64));
            Token::create([
                'user_id' => $user->id,
                'token' => $token,
            ]);

            return $this->apiResponse(
                true,
                'Sesión iniciada correctamente.',
                $token
            );
        } catch (ValidationException $exception) {
            return $this->apiResponse(false, $exception->getMessage(), null, 422);
        } catch (Exception $exception) {
            return $this->apiResponse(false, $exception->getMessage(), null, 500);
        }
    }

    /**
     * Actualizar el campo name pasándole el token y el nuevo name.
     */
    public function updateName(Request $request): JsonResponse
    {
        try {
            $data = $request->validate([
                'token' => ['required', 'string'],
                'name' => ['required', 'string', 'max:255'],
            ]);

            $tokenRecord = Token::where('token', $data['token'])->first();

            if (! $tokenRecord || ! $tokenRecord->user) {
                return $this->apiResponse(
                    false,
                    'Token inválido o no encontrado.',
                    null,
                    401
                );
            }

            $user = $tokenRecord->user;
            $user->name = $data['name'];
            $user->save();

            return $this->apiResponse(
                true,
                'Nombre de usuario actualizado correctamente.',
                $user
            );
        } catch (ValidationException $exception) {
            return $this->apiResponse(false, $exception->getMessage(), null, 422);
        } catch (Exception $exception) {
            return $this->apiResponse(false, $exception->getMessage(), null, 500);
        }
    }
}
