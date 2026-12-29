-- Zephyr MCUmgr Simple Management Protocol (SMP) dissector
--
-- Designed for the QEMU lab configuration using MCUmgr over UDP/1616.
-- Install/load in Wireshark with:
--   wireshark -X lua_script:smp_dissector.lua
--
-- SMP header (8 bytes, network byte order for multi-byte fields):
--   byte 0: reserved[7:5], version[4:3], operation[2:0]
--   byte 1: flags
--   bytes 2-3: data length
--   bytes 4-5: group ID
--   byte 6: sequence number
--   byte 7: command ID

-- Wireshark already has a protocol named "smp" for Bluetooth Security
-- Manager Protocol, so use a unique internal name for Zephyr MCUmgr SMP.
local smp = Proto("zephyr_smp", "Zephyr MCUmgr SMP")

local f = smp.fields

f.op_byte = ProtoField.uint8("zephyr_smp.op_byte", "Operation byte", base.HEX)
f.reserved = ProtoField.uint8("zephyr_smp.reserved", "Reserved", base.DEC,
                              nil, 0xe0)
f.version = ProtoField.uint8("zephyr_smp.version", "Version", base.DEC,
                             nil, 0x18)
f.operation = ProtoField.uint8("zephyr_smp.operation", "Operation", base.DEC,
                               nil, 0x07)
f.flags = ProtoField.uint8("zephyr_smp.flags", "Flags", base.HEX)
f.data_length = ProtoField.uint16("zephyr_smp.data_length", "Data length", base.DEC)
f.group = ProtoField.uint16("zephyr_smp.group", "Management group", base.DEC)
f.sequence = ProtoField.uint8("zephyr_smp.sequence", "Sequence number", base.DEC)
f.command = ProtoField.uint8("zephyr_smp.command", "Command ID", base.DEC)
f.data = ProtoField.bytes("zephyr_smp.data", "Data")

f.cbor = ProtoField.string("zephyr_smp.cbor", "CBOR")
f.cbor_type = ProtoField.string("zephyr_smp.cbor.type", "CBOR type")
f.cbor_key = ProtoField.string("zephyr_smp.cbor.key", "CBOR key")
f.cbor_value = ProtoField.string("zephyr_smp.cbor.value", "CBOR value")

local operation_names = {
    [0] = "Read request",
    [1] = "Read response",
    [2] = "Write request",
    [3] = "Write response",
}

local group_names = {
    [0] = "Default/OS",
    [1] = "Image management",
    [2] = "Statistics management",
    [3] = "Run management",
    [4] = "Filesystem management",
    [5] = "Shell management",
    [6] = "Enumeration management",
}

-- Command 0 in group 0 is Echo.
local command_names = {
    [0] = {
        [0] = "Echo",
        [1] = "Console echo",
        [2] = "Task statistics",
        [3] = "MP statistics",
        [4] = "Reset",
        [5] = "MCUmgr parameters",
    },
}

local function operation_label(value)
    return operation_names[value] or "Unknown operation"
end

local function group_label(value)
    return group_names[value] or "Unknown group"
end

local function command_label(group, command)
    if command_names[group] and command_names[group][command] then
        return command_names[group][command]
    end
    return "Unknown command"
end

local function add_cbor_text(tree, tvb, offset, label)
    if offset >= tvb:len() then
        return offset
    end

    local initial = tvb(offset, 1):uint()
    local major = bit.rshift(initial, 5)
    local additional = bit.band(initial, 0x1f)
    tree:add(f.cbor_type, tvb(offset, 1),
             string.format("CBOR major type %d", major))

    -- Text string with a one-byte length: 0x60 through 0x77.
    if major == 3 and additional < 24 then
        local length = additional
        local start = offset + 1
        if start + length <= tvb:len() then
            local value = tvb(start, length):string()
            local range = tvb(offset, length + 1)
            tree:add(f.cbor_value, range, value)
            if label then
                tree:append_text(string.format(" (%s = %s)", label, value))
            end
            return start + length
        end
    end

    return offset + 1
end

-- Decode the common MCUmgr Echo forms:
--   a1 61 64 65 <text>       definite map: {"d": "..."}
--   bf 61 72 65 <text> ff    indefinite map: {"r": "..."}
local function decode_echo_cbor(tree, tvb, offset, length)
    if length == 0 or offset + length > tvb:len() then
        return
    end

    local data = tvb(offset, length)
    tree:add(f.cbor, data, "CBOR echo data")

    local first = tvb(offset, 1):uint()
    local cursor = offset
    local indefinite = false
    local pairs = 0

    if first == 0xbf then
        indefinite = true
        pairs = 1
        cursor = cursor + 1
    elseif bit.band(first, 0xf0) == 0xa0 then
        pairs = bit.band(first, 0x0f)
        cursor = cursor + 1
    else
        tree:add(f.cbor_type, tvb(offset, 1), "Unsupported CBOR root type")
        return
    end

    for _ = 1, pairs do
        local key_start = cursor
        if cursor >= offset + length then return end
        local key_initial = tvb(cursor, 1):uint()
        if bit.rshift(key_initial, 5) ~= 3 or bit.band(key_initial, 0x1f) >= 24 then
            return
        end
        local key_length = bit.band(key_initial, 0x1f)
        local key_data_start = cursor + 1
        if key_data_start + key_length > offset + length then return end
        local key = tvb(key_data_start, key_length):string()
        tree:add(f.cbor_key, tvb(key_start, key_length + 1), key)
        cursor = key_data_start + key_length
        cursor = add_cbor_text(tree, tvb, cursor, key)
    end

    if indefinite and cursor < offset + length and tvb(cursor, 1):uint() == 0xff then
        tree:add(f.cbor_type, tvb(cursor, 1), "CBOR break (end of map)")
    end
end

function smp.dissector(tvb, pinfo, tree)
    if tvb:len() < 8 then
        return 0
    end

    pinfo.cols.protocol = "SMP"

    local op_byte = tvb(0, 1):uint()
    local flags = tvb(1, 1):uint()
    local data_length = tvb(2, 2):uint()
    local group = tvb(4, 2):uint()
    local sequence = tvb(6, 1):uint()
    local command = tvb(7, 1):uint()

    local operation = bit.band(op_byte, 0x07)
    local op_name = operation_label(operation)
    local group_name = group_label(group)
    local command_name = command_label(group, command)

    pinfo.cols.info = string.format("%s, %s/%s, seq=%d",
                                    op_name, group_name, command_name, sequence)

    local root = tree:add(smp, tvb(),
        string.format("MCUmgr SMP: %s, %s/%s",
                      op_name, group_name, command_name))

    local header = root:add(tvb(0, 8), "SMP header")
    local op_tree = header:add(f.op_byte, tvb(0, 1), op_byte)
    op_tree:append_text(string.format(" (0x%02x)", op_byte))
    op_tree:add(f.reserved, tvb(0, 1))
    op_tree:add(f.version, tvb(0, 1))
    op_tree:add(f.operation, tvb(0, 1), operation)
        :append_text(" (" .. op_name .. ")")

    header:add(f.flags, tvb(1, 1))
    header:add(f.data_length, tvb(2, 2))
    header:add(f.group, tvb(4, 2), group)
        :append_text(string.format(" (%s)", group_name))
    header:add(f.sequence, tvb(6, 1))
    header:add(f.command, tvb(7, 1), command)
        :append_text(string.format(" (%s)", command_name))

    local available = tvb:len() - 8
    local actual_length = math.min(data_length, available)
    if actual_length > 0 then
        local data_tree = root:add(f.data, tvb(8, actual_length))
        if group == 0 and command == 0 then
            decode_echo_cbor(data_tree, tvb, 8, actual_length)
        end
    end

    return tvb:len()
end

-- The QEMU lab forwards host UDP/1616 to the Zephyr guest's UDP/1616.
local udp_table = DissectorTable.get("udp.port")
udp_table:add(1616, smp)

