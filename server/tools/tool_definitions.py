MEMORY_TOOL_DEFINITIONS = [
    {
        "type": "function",
        "name": "memory_save",
        "description": (
            "Salva uma informação na memória persistente do JARVIS. "
            "Use somente quando o usuário pedir explicitamente para "
            "lembrar, guardar, memorizar ou salvar uma informação."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "Informação completa que deve ser lembrada.",
                },
                "category": {
                    "type": "string",
                    "description": (
                        "Categoria curta, como project, preference, " "work ou general."
                    ),
                },
            },
            "required": ["content", "category"],
            "additionalProperties": False,
        },
        "strict": True,
    },
    {
        "type": "function",
        "name": "memory_search",
        "description": ("Pesquisa informações na memória persistente do JARVIS."),
        "parameters": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Assunto que deve ser pesquisado.",
                },
                "limit": {
                    "type": "integer",
                    "description": "Quantidade máxima de resultados.",
                },
            },
            "required": ["query", "limit"],
            "additionalProperties": False,
        },
        "strict": True,
    },
    {
        "type": "function",
        "name": "memory_update",
        "description": (
            "Atualiza uma memória persistente existente. "
            "Primeiro pesquise a memória para descobrir seu ID. "
            "Use quando o usuário pedir explicitamente para corrigir "
            "ou alterar uma informação lembrada anteriormente."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "memory_id": {
                    "type": "integer",
                    "description": "ID da memória que será atualizada.",
                },
                "content": {
                    "type": "string",
                    "description": "Novo conteúdo completo da memória.",
                },
                "category": {
                    "type": ["string", "null"],
                    "description": ("Nova categoria ou null para manter a existente."),
                },
            },
            "required": [
                "memory_id",
                "content",
                "category",
            ],
            "additionalProperties": False,
        },
        "strict": True,
    },
    {
        "type": "function",
        "name": "memory_delete",
        "description": (
            "Solicita a exclusão de uma memória persistente. "
            "Primeiro pesquise para identificar exatamente a memória. "
            "A exclusão é uma operação destrutiva e deverá passar "
            "pelo sistema de confirmação do JARVIS."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "memory_id": {
                    "type": "integer",
                    "description": "ID da memória que deve ser excluída.",
                },
            },
            "required": ["memory_id"],
            "additionalProperties": False,
        },
        "strict": True,
    },
]
