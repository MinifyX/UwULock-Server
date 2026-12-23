import { PasswordInput as SuitePasswordInput } from '@uwusuite/design';

type Props = {
  value: string;
  onChange: (value: string) => void;
  autoFocus?: boolean;
  disabled?: boolean;
  autoComplete?: string;
  id?: string;
  name?: string;
  label?: string;
  /** The form's error is about this field: marked, and read out with it. */
  invalid?: boolean;
  /** The id of the text that explains the field or its error. */
  describedBy?: string;
};

/** The package's password field (eye to peek, Caps Lock note) with this app's string `onChange`. */
export function PasswordInput({ onChange, label, invalid, describedBy, ...rest }: Props) {
  return (
    <SuitePasswordInput
      {...rest}
      onChange={(event) => onChange(event.target.value)}
      aria-label={label}
      aria-invalid={invalid || undefined}
      aria-describedby={describedBy}
    />
  );
}
