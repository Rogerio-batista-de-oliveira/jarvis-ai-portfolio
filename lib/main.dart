import 'package:flutter/material.dart';

import 'core/ai/ai_service.dart';


void main() {
  runApp(const JarvisApp());
}


class JarvisApp extends StatelessWidget {
  const JarvisApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'JARVIS AI',
      theme: ThemeData.dark(),
      home: const JarvisHome(),
    );
  }
}


class JarvisHome extends StatefulWidget {
  const JarvisHome({super.key});

  @override
  State<JarvisHome> createState() => _JarvisHomeState();
}


class _JarvisHomeState extends State<JarvisHome> {
  static const Color cyan = Color(0xFF00D9FF);

  final TextEditingController _controller =
      TextEditingController();

  final AiService _aiService = AiService();

  String status = 'SISTEMA ONLINE';
  String response = 'Olá. Estou pronto para ajudar.';

  bool _isProcessing = false;

  String? _pendingActionId;


  bool get _hasPendingConfirmation =>
      _pendingActionId != null;


  @override
  void initState() {
    super.initState();

    _recoverPendingAction();
  }


  Future<void> _recoverPendingAction() async {
    final pendingActions =
        await _aiService.getPendingActions();

    if (!mounted) {
      return;
    }

    if (pendingActions.isEmpty) {
      return;
    }

    final pendingAction = pendingActions.first;

    setState(() {
      _pendingActionId = pendingAction.actionId;

      status = 'AGUARDANDO CONFIRMAÇÃO';

      response =
          'Existe uma ação aguardando sua confirmação:\n\n'
          '${pendingAction.description}';
    });
  }


  Future<void> sendCommand() async {
    final command = _controller.text.trim();

    if (command.isEmpty ||
        _isProcessing ||
        _hasPendingConfirmation) {
      return;
    }

    setState(() {
      _isProcessing = true;
      status = 'PROCESSANDO';
      response = 'Analisando...';
    });

    _controller.clear();

    final jarvisResponse =
        await _aiService.sendMessage(command);

    if (!mounted) {
      return;
    }

    setState(() {
      response = jarvisResponse.response;
      _pendingActionId =
          jarvisResponse.pendingActionId;

      if (jarvisResponse.requiresConfirmation) {
        status = 'AGUARDANDO CONFIRMAÇÃO';
      } else if (jarvisResponse.status == 'error') {
        status = 'ERRO';
      } else {
        status = 'SISTEMA ONLINE';
      }

      _isProcessing = false;
    });
  }


  Future<void> confirmPendingAction() async {
    final actionId = _pendingActionId;

    if (actionId == null || _isProcessing) {
      return;
    }

    setState(() {
      _isProcessing = true;
      status = 'EXECUTANDO';
    });

    final result =
        await _aiService.confirmAction(actionId);

    if (!mounted) {
      return;
    }

    setState(() {
      response = result.message;
      _isProcessing = false;

      if (result.success) {
        _pendingActionId = null;
        status = 'SISTEMA ONLINE';
      } else {
        status = 'AGUARDANDO CONFIRMAÇÃO';
      }
    });
  }


  Future<void> cancelPendingAction() async {
    final actionId = _pendingActionId;

    if (actionId == null || _isProcessing) {
      return;
    }

    setState(() {
      _isProcessing = true;
      status = 'CANCELANDO';
    });

    final result =
        await _aiService.cancelAction(actionId);

    if (!mounted) {
      return;
    }

    setState(() {
      response = result.message;
      _isProcessing = false;

      if (result.success) {
        _pendingActionId = null;
        status = 'SISTEMA ONLINE';
      } else {
        status = 'AGUARDANDO CONFIRMAÇÃO';
      }
    });
  }


  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }


  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: const Color(0xFF03080D),
      body: SafeArea(
        child: Column(
          children: [
            _buildHeader(),

            Expanded(
              child: _buildCentralArea(),
            ),

            if (_hasPendingConfirmation)
              _buildAuthorizationPanel(),

            _buildCommandBar(),
          ],
        ),
      ),
    );
  }


  Widget _buildHeader() {
    return Container(
      padding: const EdgeInsets.symmetric(
        horizontal: 24,
        vertical: 18,
      ),
      decoration: const BoxDecoration(
        border: Border(
          bottom: BorderSide(
            color: cyan,
            width: 0.5,
          ),
        ),
      ),
      child: Row(
        children: [
          const Icon(
            Icons.memory,
            color: cyan,
          ),

          const SizedBox(width: 12),

          const Text(
            'JARVIS',
            style: TextStyle(
              color: cyan,
              fontSize: 22,
              fontWeight: FontWeight.w600,
              letterSpacing: 4,
            ),
          ),

          const Spacer(),

          Container(
            width: 8,
            height: 8,
            decoration: BoxDecoration(
              color: _statusColor(),
              shape: BoxShape.circle,
            ),
          ),

          const SizedBox(width: 8),

          Flexible(
            child: Text(
              status,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                color: Colors.white70,
                fontSize: 12,
                letterSpacing: 1.5,
              ),
            ),
          ),
        ],
      ),
    );
  }


  Widget _buildCentralArea() {
    return LayoutBuilder(
      builder: (context, constraints) {
        final compact =
            constraints.maxHeight < 520;

        final coreSize =
            compact ? 130.0 : 180.0;

        final iconSize =
            compact ? 58.0 : 80.0;

        return SingleChildScrollView(
          padding: EdgeInsets.symmetric(
            horizontal: 24,
            vertical: compact ? 16 : 30,
          ),
          child: ConstrainedBox(
            constraints: BoxConstraints(
              minHeight: constraints.maxHeight > 0
                  ? constraints.maxHeight -
                      (compact ? 32 : 60)
                  : 0,
            ),
            child: Center(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  AnimatedContainer(
                    duration:
                        const Duration(milliseconds: 300),
                    width: coreSize,
                    height: coreSize,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      border: Border.all(
                        color: _coreColor(),
                        width: 2,
                      ),
                      boxShadow: [
                        BoxShadow(
                          color: _coreGlowColor(),
                          blurRadius:
                              _isProcessing ? 50 : 35,
                          spreadRadius:
                              _isProcessing ? 8 : 4,
                        ),
                      ],
                    ),
                    child: Icon(
                      _isProcessing
                          ? Icons.sync
                          : _hasPendingConfirmation
                              ? Icons.security
                              : Icons.graphic_eq,
                      size: iconSize,
                      color: _coreColor(),
                    ),
                  ),

                  SizedBox(
                    height: compact ? 22 : 40,
                  ),

                  const Text(
                    'ASSISTENTE INTELIGENTE',
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      color: Colors.white54,
                      letterSpacing: 4,
                    ),
                  ),

                  const SizedBox(height: 20),

                  ConstrainedBox(
                    constraints: const BoxConstraints(
                      maxWidth: 900,
                    ),
                    child: SelectableText(
                      response,
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        color: Colors.white,
                        fontSize: 18,
                        height: 1.5,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }


  Widget _buildAuthorizationPanel() {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.fromLTRB(
        24,
        14,
        24,
        14,
      ),
      decoration: const BoxDecoration(
        color: Color(0xFF09131C),
        border: Border(
          top: BorderSide(
            color: Color(0x99FF9800),
            width: 1,
          ),
          bottom: BorderSide(
            color: Color(0x55FF9800),
            width: 1,
          ),
        ),
      ),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(
            maxWidth: 900,
          ),
          child: Wrap(
            alignment: WrapAlignment.center,
            crossAxisAlignment:
                WrapCrossAlignment.center,
            spacing: 16,
            runSpacing: 12,
            children: [
              const Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(
                    Icons.warning_amber_rounded,
                    color: Colors.orangeAccent,
                  ),
                  SizedBox(width: 10),
                  Text(
                    'AUTORIZAÇÃO NECESSÁRIA',
                    style: TextStyle(
                      color: Colors.orangeAccent,
                      fontWeight: FontWeight.w600,
                      letterSpacing: 1.2,
                    ),
                  ),
                ],
              ),

              OutlinedButton.icon(
                onPressed: _isProcessing
                    ? null
                    : cancelPendingAction,
                icon: const Icon(Icons.close),
                label: const Text('CANCELAR'),
                style: OutlinedButton.styleFrom(
                  foregroundColor: Colors.white70,
                  padding:
                      const EdgeInsets.symmetric(
                    horizontal: 22,
                    vertical: 14,
                  ),
                ),
              ),

              ElevatedButton.icon(
                onPressed: _isProcessing
                    ? null
                    : confirmPendingAction,
                icon: const Icon(Icons.check),
                label: const Text('CONFIRMAR'),
                style: ElevatedButton.styleFrom(
                  backgroundColor: cyan,
                  foregroundColor:
                      const Color(0xFF001015),
                  padding:
                      const EdgeInsets.symmetric(
                    horizontal: 22,
                    vertical: 14,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }


  Widget _buildCommandBar() {
    return Padding(
      padding: const EdgeInsets.all(24),
      child: Row(
        children: [
          Expanded(
            child: TextField(
              controller: _controller,
              enabled:
                  !_isProcessing &&
                  !_hasPendingConfirmation,
              onSubmitted: (_) {
                sendCommand();
              },
              style: const TextStyle(
                color: Colors.white,
              ),
              decoration: InputDecoration(
                hintText:
                    _hasPendingConfirmation
                        ? 'Confirme ou cancele a ação pendente...'
                        : _isProcessing
                            ? 'JARVIS está processando...'
                            : 'Digite ou fale um comando...',
                hintStyle: const TextStyle(
                  color: Colors.white38,
                ),
                filled: true,
                fillColor:
                    const Color(0xFF09131C),
                border: OutlineInputBorder(
                  borderRadius:
                      BorderRadius.circular(12),
                  borderSide: BorderSide.none,
                ),
                enabledBorder:
                    OutlineInputBorder(
                  borderRadius:
                      BorderRadius.circular(12),
                  borderSide:
                      const BorderSide(
                    color: Color(0x3300D9FF),
                  ),
                ),
                disabledBorder:
                    OutlineInputBorder(
                  borderRadius:
                      BorderRadius.circular(12),
                  borderSide:
                      const BorderSide(
                    color: Color(0x22FFFFFF),
                  ),
                ),
                focusedBorder:
                    OutlineInputBorder(
                  borderRadius:
                      BorderRadius.circular(12),
                  borderSide:
                      const BorderSide(
                    color: cyan,
                  ),
                ),
              ),
            ),
          ),

          const SizedBox(width: 12),

          IconButton(
            onPressed:
                _isProcessing ||
                        _hasPendingConfirmation
                    ? null
                    : () {
                        setState(() {
                          response =
                              'O sistema de voz será ativado em uma próxima etapa.';
                        });
                      },
            iconSize: 32,
            color: cyan,
            disabledColor: Colors.white24,
            tooltip: 'Microfone',
            icon: const Icon(Icons.mic),
          ),

          const SizedBox(width: 8),

          IconButton(
            onPressed:
                _isProcessing ||
                        _hasPendingConfirmation
                    ? null
                    : sendCommand,
            iconSize: 30,
            color: cyan,
            disabledColor: Colors.white24,
            tooltip: 'Enviar',
            icon: _isProcessing
                ? const SizedBox(
                    width: 24,
                    height: 24,
                    child:
                        CircularProgressIndicator(
                      strokeWidth: 2,
                    ),
                  )
                : const Icon(Icons.send),
          ),
        ],
      ),
    );
  }


  Color _statusColor() {
    if (_isProcessing ||
        _hasPendingConfirmation) {
      return Colors.orangeAccent;
    }

    if (status == 'ERRO') {
      return Colors.redAccent;
    }

    return Colors.greenAccent;
  }


  Color _coreColor() {
    if (_isProcessing ||
        _hasPendingConfirmation) {
      return Colors.orangeAccent;
    }

    return cyan;
  }


  Color _coreGlowColor() {
    if (_isProcessing ||
        _hasPendingConfirmation) {
      return const Color(0x55FF9800);
    }

    return const Color(0x5500D9FF);
  }
}