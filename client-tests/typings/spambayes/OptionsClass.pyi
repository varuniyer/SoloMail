class OptionsClass:
    def __getitem__(
        self, key: tuple[str, str]
    ) -> bool | int | float | str | tuple[bool | int | float | str, ...]: ...
