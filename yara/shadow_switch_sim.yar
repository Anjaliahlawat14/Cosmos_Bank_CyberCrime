/*
  Detection rules for the SIMULATED shadow-switch implant artefacts in this
  repository. They match this project's training data only (marker strings in
  the XOR-decoded configuration), not any real malware.
*/
rule ShadowSwitch_Sim_Config_Decoded
{
    meta:
        description = "Decoded configuration of the simulated shadow-switch implant"
        author      = "Cosmos Bank case-study project"
        date        = "2026-11-22"
    strings:
        $profile  = "SHADOW-SWITCH-SIM" ascii
        $campaign = "COSMOS-CASHOUT-2018-SIM" ascii
        $f39      = "auto_reply_field39" ascii
        $nofwd    = "forward_to_cbs\":false" ascii
        $mutex    = "Global\\\\SwitchSync_2C9A" ascii
    condition:
        $profile and 2 of ($campaign, $f39, $nofwd, $mutex)
}

rule ShadowSwitch_Sim_Config_XOR6C_Stage
{
    meta:
        description = "Base64-decoded (still XOR 0x6C) configuration blob"
    strings:
        $x = "SHADOW-SWITCH-SIM" xor(0x6c-0x6c) ascii
    condition:
        $x
}
