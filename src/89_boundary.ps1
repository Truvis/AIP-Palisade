#region ---------------------------------------------------------------- Engine boundary
# Background runspaces and Pester load everything above this line with -EngineOnly: the engine, the window
# definitions and the functions of the window and of the command line, none of which do anything until called.
# Below it is only the code that starts Palisade. The build fails when a test file uses a function defined
# below this line, because such a function does not exist for a suite.
if ($EngineOnly) { return }
#endregion
