import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;


class JarvisResponse {
  final String response;
  final String status;
  final String? pendingActionId;

  const JarvisResponse({
    required this.response,
    required this.status,
    this.pendingActionId,
  });

  bool get requiresConfirmation =>
      status == 'pending_confirmation' &&
      pendingActionId != null;
}


class ActionResult {
  final bool success;
  final String message;

  const ActionResult({
    required this.success,
    required this.message,
  });
}


class PendingActionInfo {
  final String actionId;
  final String toolName;
  final String description;
  final Map<String, dynamic> arguments;

  const PendingActionInfo({
    required this.actionId,
    required this.toolName,
    required this.description,
    required this.arguments,
  });
}


class AiService {
  static const String _baseUrl =
      'http://127.0.0.1:8000';

  final http.Client? _client;
  final String? _token;
  factory AiService({
    http.Client? client,
    Map<String, String>? environment,
  }) {
    return AiService._(
      client,
      _readToken(environment ?? Platform.environment),
    );
  }
  AiService._(this._client, this._token);
  static String? _readToken(Map<String, String> environment) {
    final token = environment['JARVIS_LOCAL_API_TOKEN'];
    if (token == null ||
        token.length != 64 ||
        RegExp(r'[^0-9a-f]').hasMatch(token)) {
      return null;
    }
    return token;
  }
  bool get isAuthenticationConfigured => _token != null;
  Future<http.Response> _request(
    String method,
    Uri uri, {
    String? jsonBody,
    required Duration timeout,
  }) async {
    final token = _token;
    if (token == null) {
      throw StateError('local_api_authentication_not_configured');
    }
    if (uri.scheme != 'http' ||
        uri.host != '127.0.0.1' ||
        uri.port != 8000 ||
        uri.userInfo.isNotEmpty) {
      throw StateError('invalid_local_api_destination');
    }
    final request = http.Request(method, uri)
      ..followRedirects = false;
    request.headers['Authorization'] = 'Bearer $token';
    if (jsonBody != null) {
      request.headers['Content-Type'] =
          'application/json; charset=UTF-8';
      request.body = jsonBody;
    }
    final client = _client ?? http.Client();
    try {
      return await (() async {
        final streamed = await client.send(request);
        return http.Response.fromStream(streamed);
      })().timeout(timeout);
    } finally {
      if (_client == null) {
        client.close();
      }
    }
  }
  Future<JarvisResponse> sendMessage(
    String message,
  ) async {
    if (!isAuthenticationConfigured) {
      return const JarvisResponse(
        response: 'Token local n\u00e3o configurado.',
        status: 'error',
      );
    }
    final uri = Uri.parse(
      '$_baseUrl/chat',
    );

    try {
      final response = await _request(
        'POST',
        uri,
        jsonBody: jsonEncode({'message': message}),
        timeout: const Duration(seconds: 60),
      );
      if (response.statusCode == 401) {
        return const JarvisResponse(
          response: 'Autentica\u00e7\u00e3o local rejeitada.',
          status: 'error',
        );
      }

      if (response.statusCode == 200) {
        final data = jsonDecode(
          utf8.decode(response.bodyBytes),
        );

        return JarvisResponse(
          response:
              data['response']?.toString() ??
              'JARVIS não retornou uma resposta.',
          status:
              data['status']?.toString() ??
              'completed',
          pendingActionId:
              data['pending_action_id']
                  ?.toString(),
        );
      }

      return JarvisResponse(
        response:
            'Erro do JARVIS Core: '
            '${response.statusCode}',
        status: 'error',
      );
    } catch (_) {
      return const JarvisResponse(
        response:
            'Não foi possível conectar '
            'ao JARVIS Core.',
        status: 'error',
      );
    }
  }

  Future<List<PendingActionInfo>>
      getPendingActions() async {
    final uri = Uri.parse(
      '$_baseUrl/permissions/pending',
    );

    try {
      final response = await _request(
        'GET',
        uri,
        timeout: const Duration(seconds: 10),
      );

      if (response.statusCode != 200) {
        return [];
      }

      final data = jsonDecode(
        utf8.decode(response.bodyBytes),
      );

      final rawActions =
          data['pending_actions'];

      if (rawActions is! List) {
        return [];
      }

      final actions = <PendingActionInfo>[];

      for (final rawAction in rawActions) {
        if (rawAction is! Map) {
          continue;
        }

        final action =
            Map<String, dynamic>.from(
          rawAction,
        );

        final rawArguments =
            action['arguments'];

        Map<String, dynamic> arguments = {};

        if (rawArguments is Map) {
          arguments =
              Map<String, dynamic>.from(
            rawArguments,
          );
        }

        final actionId =
            action['action_id']
                ?.toString();

        if (actionId == null ||
            actionId.isEmpty) {
          continue;
        }

        actions.add(
          PendingActionInfo(
            actionId: actionId,
            toolName:
                action['tool_name']
                    ?.toString() ??
                'ação',
            description:
                action['description']
                    ?.toString() ??
                'Ação aguardando confirmação.',
            arguments: arguments,
          ),
        );
      }

      return actions;
    } catch (_) {
      return [];
    }
  }

  Future<ActionResult> confirmAction(
    String actionId,
  ) async {
    if (!isAuthenticationConfigured) {
      return const ActionResult(
        success: false,
        message: 'Token local n\u00e3o configurado.',
      );
    }
    final uri = Uri.parse(
      '$_baseUrl/permissions/'
      '$actionId/confirm',
    );

    try {
      final response = await _request(
        'POST',
        uri,
        timeout: const Duration(seconds: 30),
      );
      if (response.statusCode == 401) {
        return const ActionResult(
          success: false,
          message: 'Autentica\u00e7\u00e3o local rejeitada.',
        );
      }

      if (response.statusCode == 200) {
        final data = jsonDecode(
          utf8.decode(response.bodyBytes),
        );

        final description =
            data['description']
                ?.toString();

        String message =
            'Ação confirmada e executada '
            'com sucesso.';

        if (description != null &&
            description.isNotEmpty) {
          message =
              'Ação confirmada e executada '
              'com sucesso:\n\n'
              '$description';
        }

        return ActionResult(
          success: true,
          message: message,
        );
      }

      String message =
          'Não foi possível confirmar '
          'a ação. Código: '
          '${response.statusCode}.';

      try {
        final data = jsonDecode(
          utf8.decode(response.bodyBytes),
        );

        final detail = data['detail'];

        if (detail is Map) {
          final backendMessage =
              detail['message']
                  ?.toString();

          if (backendMessage != null &&
              backendMessage.isNotEmpty) {
            message = backendMessage;
          }
        } else if (detail != null) {
          message = detail.toString();
        }
      } catch (_) {
        // Mantém a mensagem padrão.
      }

      return ActionResult(
        success: false,
        message: message,
      );
    } catch (_) {
      return const ActionResult(
        success: false,
        message:
            'Não foi possível conectar '
            'ao JARVIS Core para '
            'confirmar a ação.',
      );
    }
  }

  Future<ActionResult> cancelAction(
    String actionId,
  ) async {
    if (!isAuthenticationConfigured) {
      return const ActionResult(
        success: false,
        message: 'Token local n\u00e3o configurado.',
      );
    }
    final uri = Uri.parse(
      '$_baseUrl/permissions/'
      '$actionId/cancel',
    );

    try {
      final response = await _request(
        'POST',
        uri,
        timeout: const Duration(seconds: 30),
      );
      if (response.statusCode == 401) {
        return const ActionResult(
          success: false,
          message: 'Autentica\u00e7\u00e3o local rejeitada.',
        );
      }

      if (response.statusCode == 200) {
        return const ActionResult(
          success: true,
          message:
              'Ação cancelada. '
              'Nenhuma alteração foi feita.',
        );
      }

      String message =
          'Não foi possível cancelar '
          'a ação. Código: '
          '${response.statusCode}.';

      try {
        final data = jsonDecode(
          utf8.decode(response.bodyBytes),
        );

        final detail = data['detail'];

        if (detail != null) {
          message = detail.toString();
        }
      } catch (_) {
        // Mantém a mensagem padrão.
      }

      return ActionResult(
        success: false,
        message: message,
      );
    } catch (_) {
      return const ActionResult(
        success: false,
        message:
            'Não foi possível conectar '
            'ao JARVIS Core para '
            'cancelar a ação.',
      );
    }
  }

  Future<bool> checkConnection() async {
    final uri = Uri.parse(
      '$_baseUrl/health',
    );

    try {
      final response = await _request(
        'GET',
        uri,
        timeout: const Duration(seconds: 5),
      );

      return response.statusCode == 200;
    } catch (_) {
      return false;
    }
  }
}