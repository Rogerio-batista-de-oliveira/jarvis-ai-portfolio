SYSTEM_TOOL_DEFINITIONS = [
    {
        "type": "function",
        "name": "system_info",
        "description": (
            "Retorna informaÃ§Ãµes bÃ¡sicas e somente leitura sobre o sistema "
            "onde o JARVIS estÃ¡ sendo executado."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "path_exists",
        "description": (
            "Verifica se um arquivo ou diretÃ³rio existe dentro das raÃ­zes "
            "autorizadas do sistema de arquivos. NÃ£o modifica arquivos."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": (
                        "Caminho absoluto do arquivo ou diretÃ³rio que deve "
                        "ser verificado."
                    ),
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "list_directory",
        "description": (
            "Lista arquivos e diretÃ³rios existentes dentro de um diretÃ³rio "
            "autorizado. A ferramenta Ã© somente leitura e limita a quantidade "
            "de itens retornados."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": (
                        "Caminho absoluto do diretÃ³rio autorizado que deve "
                        "ser listado."
                    ),
                },
                "limit": {
                    "type": "integer",
                    "description": (
                        "NÃºmero mÃ¡ximo de itens que devem ser retornados. "
                        "O padrÃ£o Ã© 100 e o mÃ¡ximo permitido Ã© 200."
                    ),
                    "minimum": 1,
                    "maximum": 200,
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "create_file",
        "description": (
            "Solicita a criaÃ§Ã£o de um novo arquivo dentro das raÃ­zes "
            "autorizadas do sistema de arquivos. Esta ferramenta modifica "
            "o sistema e exige confirmaÃ§Ã£o explÃ­cita do usuÃ¡rio pelo backend. "
            "Nunca sobrescreve arquivos existentes."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": (
                        "Caminho absoluto do novo arquivo. O caminho deve "
                        "estar dentro de uma raiz autorizada e o diretÃ³rio-pai "
                        "deve existir."
                    ),
                },
                "content": {
                    "type": "string",
                    "description": (
                        "ConteÃºdo UTF-8 que serÃ¡ gravado no novo arquivo. "
                        "O backend limita o conteÃºdo a 65536 bytes."
                    ),
                },
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "edit_file",
        "description": (
            "Solicita a substituiÃ§Ã£o completa do conteÃºdo de um arquivo existente "
            "dentro das raÃ­zes autorizadas do sistema de arquivos. Esta ferramenta "
            "modifica o sistema e exige confirmaÃ§Ã£o explÃ­cita do usuÃ¡rio pelo backend. "
            "Antes da ediÃ§Ã£o, o backend cria um backup e nunca sobrescreve um backup "
            "existente."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": (
                        "Caminho absoluto do arquivo existente que deve ser editado. "
                        "O caminho deve estar dentro de uma raiz autorizada."
                    ),
                },
                "content": {
                    "type": "string",
                    "description": (
                        "Novo conteÃºdo UTF-8 que substituirÃ¡ completamente o conteÃºdo "
                        "do arquivo. O backend limita o conteÃºdo a 65536 bytes."
                    ),
                },
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "create_directory",
        "description": (
            "Solicita a criaÃ§Ã£o de um novo diretÃ³rio dentro das raÃ­zes "
            "autorizadas do sistema de arquivos. Esta ferramenta modifica "
            "o sistema e exige confirmaÃ§Ã£o explÃ­cita do usuÃ¡rio pelo backend. "
            "Nunca reutiliza ou sobrescreve um caminho existente e nÃ£o cria "
            "diretÃ³rios-pai ausentes automaticamente."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": (
                        "Caminho absoluto do novo diretÃ³rio. O caminho deve "
                        "estar dentro de uma raiz autorizada e o diretÃ³rio-pai "
                        "deve existir."
                    ),
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "move_path",
        "description": (
            "Solicita mover ou renomear um arquivo ou diretÃ³rio dentro das raÃ­zes "
            "autorizadas do sistema de arquivos. Esta ferramenta modifica o sistema "
            "e exige confirmaÃ§Ã£o explÃ­cita do usuÃ¡rio pelo backend. A origem precisa "
            "existir, o destino nunca Ã© sobrescrito e o diretÃ³rio-pai do destino "
            "precisa existir."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "source_path": {
                    "type": "string",
                    "description": (
                        "Caminho absoluto do arquivo ou diretÃ³rio existente que deve "
                        "ser movido ou renomeado. Deve estar dentro de uma raiz autorizada."
                    ),
                },
                "destination_path": {
                    "type": "string",
                    "description": (
                        "Novo caminho absoluto para o arquivo ou diretÃ³rio. Deve estar "
                        "dentro de uma raiz autorizada, nÃ£o pode existir e seu "
                        "diretÃ³rio-pai precisa existir."
                    ),
                },
            },
            "required": ["source_path", "destination_path"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "delete_path",
        "description": (
            "Solicita a remoÃ§Ã£o segura de um arquivo ou diretÃ³rio existente dentro "
            "das raÃ­zes autorizadas. Esta ferramenta modifica o sistema e exige "
            "confirmaÃ§Ã£o explÃ­cita do usuÃ¡rio pelo backend. O item NÃƒO Ã© apagado "
            "permanentemente: ele Ã© movido para a quarentena interna do JARVIS, "
            "sem sobrescrever itens existentes."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": (
                        "Caminho absoluto do arquivo ou diretÃ³rio existente que deve "
                        "ser removido da localizaÃ§Ã£o original e enviado para a quarentena. "
                        "O caminho deve estar dentro de uma raiz autorizada."
                    ),
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "list_quarantine",
        "description": (
            "Lista os itens diretamente existentes na quarentena interna "
            "do JARVIS. Esta ferramenta e somente leitura, nao modifica "
            "arquivos e nao exige confirmacao. O resultado e limitado "
            "para evitar respostas excessivamente grandes. "
            "Cada item inclui original_path, deleted_at e "
            "can_restore_original quando aplicavel. "
            "can_restore_original indica metadados compativeis "
            "e caminho original autorizado, mas nao garante "
            "que a restauracao sera possivel."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": (
                        "Numero maximo de itens retornados. O padrao e 100 "
                        "e o maximo permitido e 200."
                    ),
                    "minimum": 1,
                    "maximum": 200,
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "quarantine_info",
        "description": (
            "Consulta informacoes de um item especifico existente diretamente "
            "na quarentena interna do JARVIS. Esta ferramenta e somente leitura, "
            "nao modifica arquivos e nao exige confirmacao."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "quarantine_path": {
                    "type": "string",
                    "description": (
                        "Caminho absoluto do item existente diretamente dentro "
                        "da quarentena interna do JARVIS."
                    ),
                },
            },
            "required": ["quarantine_path"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "preview_restore_original",
        "description": (
            "Verifica se um item da quarentena do JARVIS aparenta poder "
            "ser restaurado para o seu caminho original registado. "
            "Esta ferramenta e somente leitura, nao move nem modifica "
            "ficheiros e nao exige confirmacao. Retorna can_restore "
            "e reason quando existe algum impedimento. "
            "O resultado representa apenas o estado no momento da consulta "
            "e nao garante que a restauracao futura tenha sucesso. "
            "A restauracao real exige confirmacao explicita do utilizador."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "quarantine_path": {
                    "type": "string",
                    "description": (
                        "Caminho absoluto do item existente diretamente "
                        "na quarentena interna do JARVIS."
                    ),
                },
            },
            "required": ["quarantine_path"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "restore_path",
        "description": (
            "Solicita a restauracao segura de um arquivo ou diretorio existente "
            "na quarentena interna do JARVIS para um destino autorizado. Esta "
            "ferramenta modifica o sistema e exige confirmacao explicita do usuario "
            "pelo backend. Somente itens diretos da quarentena podem ser restaurados "
            "e o destino nunca e sobrescrito."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "quarantine_path": {
                    "type": "string",
                    "description": (
                        "Caminho absoluto do item existente diretamente dentro da "
                        "quarentena interna do JARVIS."
                    ),
                },
                "destination_path": {
                    "type": "string",
                    "description": (
                        "Caminho absoluto autorizado para onde o item deve ser "
                        "restaurado. O destino nao pode existir e seu diretorio-pai "
                        "precisa existir."
                    ),
                },
            },
            "required": ["quarantine_path", "destination_path"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "restore_original_path",
        "description": (
            "Solicita a restauracao segura de um arquivo ou diretorio da quarentena "
            "para o caminho original registrado nos metadados internos do JARVIS. "
            "O caminho original nunca e inferido pelo nome do item. Esta ferramenta "
            "modifica o sistema e exige confirmacao explicita do usuario pelo backend. "
            "O destino deve continuar autorizado e nunca e sobrescrito."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "quarantine_path": {
                    "type": "string",
                    "description": (
                        "Caminho absoluto do item existente diretamente dentro da "
                        "quarentena interna do JARVIS."
                    ),
                },
            },
            "required": ["quarantine_path"],
            "additionalProperties": False,
        },
    },
]
