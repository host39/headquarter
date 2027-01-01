-- No plaintext copy exists after migration and the hub cannot recover sealed preferences.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM app_pin_preferences WHERE encrypted) THEN
    RAISE EXCEPTION 'Cannot remove encrypted app pin storage while encrypted preferences exist';
  END IF;
END;
$$;

DROP TABLE app_pin_preferences;
